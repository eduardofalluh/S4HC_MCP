"""The SAP BTP package agrees with the code: manifest.yml, the XSUAA descriptor, the pins, .cfignore, the
cockpit zip (scripts/build_btp_zip.sh) and the client script (scripts/btp_set_client.sh, run against a
stand-in cf that records its calls). No real cf, BTP or SAP is reached."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import secrets
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from src.s4hc import connector, tenants

ROOT = Path(__file__).resolve().parent.parent
RUNTIME_FILES = ("server.py", "requirements.txt", "runtime.txt", "Procfile", "manifest.yml")
CALM_CLIENTS = ("arhaus", "bauer_afs", "ebsco", "highlander_silver", "syntax", "lig", "lutron", "nhl", "nebco",
                "new_found_gold", "sciens", "talon_metals", "uni_select", "vanderwell")
BASH = shutil.which("bash")
GIT = shutil.which("git")


def manifest() -> dict:
    """The few keys of manifest.yml this deployment uses (read without a YAML library)."""
    text = (ROOT / "manifest.yml").read_text()
    out: dict = {"services": [], "env": {}, "buildpacks": []}
    section = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if m := re.match(r"^  - name: (\S+)$", line):
            out["name"] = m.group(1)
        elif m := re.match(r"^    (\w[\w-]*):\s*(.*)$", line):
            section, value = m.group(1), m.group(2)
            if value:
                out[section] = value
        elif m := re.match(r"^      - (\S+)$", line):
            out[section].append(m.group(1))
        elif m := re.match(r"^      ([A-Z0-9_]+): (.*)$", line):
            out[section][m.group(1)] = m.group(2)
    return out


def source() -> str:
    return "\n".join(p.read_text() for p in [ROOT / "server.py", *sorted((ROOT / "src").rglob("*.py"))])


# ------------------------------------------------------------ manifest, descriptor, pins

def test_manifest_is_the_connector():
    m = manifest()
    assert m["name"] == "syntax-s4-mcp" and m["buildpacks"] == ["python_buildpack"]
    assert m["env"]["S4HC_SIGNIN_INSTANCE"] == "s4-mcp-claude-auth" and m["services"] == ["s4-mcp-claude-auth"]
    assert m["command"] == "python server.py --http --host 0.0.0.0 --port $PORT"
    assert (ROOT / "Procfile").read_text().strip() == f"web: {m['command']}"
    code = source()
    for var in m["env"]:  # every variable it sets is one the code reads
        assert var in code, var


def test_manifest_holds_no_secret():
    for var in manifest()["env"]:
        assert not re.search(r"PASSWORD|SECRET|TOKEN|_KEY$|CREDENTIAL", var), var


def test_descriptor_matches_the_connector():
    xs = json.loads((ROOT / "deploy/btp/xs-security-claude.json").read_text())
    assert [s["name"] for s in xs["scopes"]] == ["$XSAPPNAME.Claude"]
    own = connector._signin("s4-mcp-claude-auth", json.dumps({"xsuaa": [{"name": "s4-mcp-claude-auth", "credentials": {
        "url": "https://x.authentication.example.com", "xsappname": "s4-mcp-claude!t9", "clientid": "sb-x"}}]}))
    assert own["scope"] == "s4-mcp-claude!t9.Claude"  # what $XSAPPNAME.Claude becomes
    (role,) = xs["role-templates"]
    assert role["scope-references"] == ["$XSAPPNAME.Claude"]
    (collection,) = xs["role-collections"]
    assert collection["name"] == "S4 MCP Claude" and collection["role-template-references"] == [
        f"$XSAPPNAME.{role['name']}"]
    assert "role collection S4 MCP Claude" in (ROOT / "src/s4hc/connector.py").read_text()
    oauth = xs["oauth2-configuration"]
    claude, *own_pages = oauth["redirect-uris"]
    assert claude == "https://claude.ai/api/mcp/auth_callback"
    # The connector's own return address, where a person's sign-in to a client's S/4HANA is checked
    # (person_signin.py): exact https addresses, never a wildcard another app could receive codes on.
    assert own_pages and all(re.fullmatch(r"https://[a-z0-9.-]+/signin/callback", u) for u in own_pages)
    assert oauth["credential-types"] == ["binding-secret"]
    assert set(oauth["grant-types"]) == {"authorization_code", "refresh_token"}


def test_python_and_pins():
    assert re.fullmatch(r"python-3\.12\.x\s*", (ROOT / "runtime.txt").read_text())
    lines = (ROOT / "requirements.txt").read_text().splitlines()
    pins = [line.split("#")[0].strip() for line in lines if line.split("#")[0].strip()]
    for pin in pins:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+(\[[a-z,]+\])?==[0-9][0-9A-Za-z.]*", pin), pin  # no git+, no URL
    named = {re.split(r"[\[=]", p)[0].lower() for p in pins}
    assert {"fastmcp", "mcp", "pydantic", "requests", "python-dotenv", "starlette", "anyio", "pyjwt",
            "cryptography"} <= named
    test_only = lines[lines.index("# Test only") + 1:]  # the Dockerfile leaves this section out of the image
    assert [p for p in test_only if p.strip()] == [p for p in pins if p.startswith("pytest")]


def test_cfignore_keeps_secrets_out_and_the_app_in():
    patterns = [p.strip() for p in (ROOT / ".cfignore").read_text().splitlines()
                if p.strip() and not p.startswith("#")]
    for must in (".env", ".env.*", "*.pem", "*.key", ".git/", "venv/", ".venv/", "tests/", "dist/"):
        assert must in patterns, must
    shipped = [*RUNTIME_FILES, *(str(p.relative_to(ROOT)) for p in (ROOT / "src").rglob("*.py"))]
    for path in shipped:
        for pattern in patterns:
            name = pattern.rstrip("/")
            assert not (fnmatch.fnmatch(path, name) or fnmatch.fnmatch(path.split("/")[0], name)), (path, pattern)


def test_calm_client_names_work_here(monkeypatch):
    for name in CALM_CLIENTS:
        monkeypatch.setenv(f"S4HC_TENANT_{name.upper()}_BASE_URL", f"https://{name.replace('_', '')}-api.s4hana.cloud.sap")
    assert set(tenants.configured()) == set(CALM_CLIENTS)


# ------------------------------------------------------------ the cockpit zip

def _git(repo: Path, *args: str) -> str:
    env = {"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull}
    return subprocess.run([GIT, "-c", "user.name=test", "-c", "user.email=test@example.com",
                           "-c", "commit.gpgsign=false", "-c", f"core.hooksPath={os.devnull}", *args],
                          cwd=repo, env=env, check=True, capture_output=True, text=True).stdout


@pytest.mark.skipif(not (BASH and GIT), reason="needs bash and git")
def test_the_zip_holds_the_committed_app_only(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in RUNTIME_FILES:
        shutil.copy(ROOT / name, repo / name)
    shutil.copytree(ROOT / "src", repo / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (repo / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/build_btp_zip.sh", repo / "scripts/build_btp_zip.sh")
    (repo / "tests").mkdir()
    (repo / "tests/test_x.py").write_text("x = 1\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "app")
    (repo / ".env").write_text(f"S4HC_PASSWORD={secrets.token_urlsafe(12)}\n")  # never committed, never shipped
    (repo / "server.py").write_text("# an uncommitted edit\n")
    env = {"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    run = subprocess.run([BASH, "scripts/build_btp_zip.sh"], cwd=repo, env=env, capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "uncommitted changes" in run.stdout and "Built dist/s4-mcp-btp.zip" in run.stdout
    with zipfile.ZipFile(repo / "dist/s4-mcp-btp.zip") as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        assert b"uncommitted" not in z.read("server.py")
        shipped = z.read("requirements.txt").decode()
    assert set(RUNTIME_FILES) <= set(names) and "src/s4hc/connector.py" in names
    assert all(n in RUNTIME_FILES or n.startswith("src/") for n in names), names
    # the buildpack installs requirements.txt whole: the test-only section stays out, as in the Dockerfile
    assert "pytest" not in shipped and "# Test only" not in shipped and "fastmcp==" in shipped


# ------------------------------------------------------------ the client script

@pytest.fixture
def cf(tmp_path):
    """A stand-in cf that records each call, one argument per bracket."""
    bin_dir, log = tmp_path / "bin", tmp_path / "cf.log"
    bin_dir.mkdir()
    (bin_dir / "cf").write_text('#!/bin/sh\nfor a in "$@"; do printf "[%s]" "$a"; done >> "$CF_LOG"\n'
                                'echo >> "$CF_LOG"\n')
    (bin_dir / "cf").chmod(0o755)

    def run(*args, stdin="", with_cf=True):
        env = {"PATH": (f"{bin_dir}:" if with_cf else "") + "/usr/bin:/bin", "CF_LOG": str(log)}
        out = subprocess.run([BASH, str(ROOT / "scripts/btp_set_client.sh"), *args], input=stdin, env=env,
                             capture_output=True, text=True, timeout=30)
        calls = log.read_text().splitlines() if log.exists() else []
        log.unlink(missing_ok=True)
        return out.returncode, out.stdout + out.stderr, calls
    return run


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_adding_a_client(cf):
    password = secrets.token_urlsafe(16)
    answers = ["lutron", "https://my123456-api.s4hana.cloud.sap", "COMM_LUTRON", password,
               "@example.com, lee@example.org", "1710, 1720"]
    code, output, calls = cf(stdin="\n".join(answers) + "\n")
    assert code == 0, output
    assert calls == [
        "[set-env][syntax-s4-mcp][S4HC_TENANT_LUTRON_BASE_URL][https://my123456-api.s4hana.cloud.sap]",
        "[set-env][syntax-s4-mcp][S4HC_TENANT_LUTRON_USER][COMM_LUTRON]",
        f"[set-env][syntax-s4-mcp][S4HC_TENANT_LUTRON_PASSWORD][{password}]",
        "[set-env][syntax-s4-mcp][S4HC_TENANT_LUTRON_ALLOWED_USERS][@example.com, lee@example.org]",
        "[set-env][syntax-s4-mcp][S4HC_TENANT_LUTRON_ALLOWED_COMPANY_CODES][1710, 1720]",
        "[restart][syntax-s4-mcp][--strategy][rolling]",
    ]
    assert password not in output and "LUTRON is live" in output


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_changing_only_the_password(cf):
    password = secrets.token_urlsafe(16)
    code, output, calls = cf(stdin=f"bauer-afs\n\n\n{password}\n\n\n")
    assert code == 0, output
    assert calls == [f"[set-env][syntax-s4-mcp][S4HC_TENANT_BAUER_AFS_PASSWORD][{password}]",
                     "[restart][syntax-s4-mcp][--strategy][rolling]"]
    assert password not in output


@pytest.mark.skipif(not BASH, reason="needs bash")
@pytest.mark.parametrize("answers, why", [
    (["lu;tron"], "Name"),
    (["lutron", "https://evil.example.com"], "API host"),
    (["lutron", "https://my123456.s4hana.cloud.sap"], "API host"),  # the Fiori host, not the -api one
    (["lutron", "", "bad user!"], "Communication user"),
    (["lutron", "", "", "", "", "1710; drop"], "Company codes"),
])
def test_bad_answers_change_nothing(cf, answers, why):
    code, output, calls = cf(stdin="\n".join(answers + [""] * 6) + "\n")
    assert code == 1 and why in output and calls == []


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_removing_a_client(cf):
    code, output, calls = cf("--remove", "nhl")
    assert code == 0, output
    fields = ("BASE_URL", "USER", "PASSWORD", "ALLOWED_USERS", "ACCESS_FILE", "ALLOWED_COMPANY_CODES",
              "ALLOWED_COST_CENTERS", "LEDGER", "LANGUAGE", "CONTROLLING_AREA", "SIGNIN_CLIENT_ID", "SIGNIN_SCOPES",
              "SIGNIN_AUTHORIZE_URL", "SIGNIN_TOKEN_URL", "DESTINATION",
              "USER_DESTINATION", "ABAP_WRITES", "ABAP_SHARED_READS", "PERSONAL_LOGIN", "ABAP_DATA_PREVIEW")  # nothing left for a later client
    assert calls == [f"[unset-env][syntax-s4-mcp][S4HC_TENANT_NHL_{f}]" for f in fields] + [
        "[restart][syntax-s4-mcp][--strategy][rolling]"]
    # every variable the server reads for a client
    read = set(re.findall(r'get\("([A-Z_]+)"\)', (ROOT / "src/s4hc/tenants.py").read_text())) | {"BASE_URL", "PASSWORD"}
    assert read <= set(fields), read - set(fields)


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_a_client_whose_people_sign_in_themselves(cf):
    answers = ["acme", "", "", "", "", "", "", "S4_MCP_CONNECTOR"]
    code, output, calls = cf(stdin="\n".join(answers) + "\n")
    assert code == 0, output
    assert calls[0] == "[set-env][syntax-s4-mcp][S4HC_TENANT_ACME_SIGNIN_CLIENT_ID][S4_MCP_CONNECTOR]"
    code, output, calls = cf(stdin="\n".join(answers[:-1] + ["not a name;"]) + "\n")
    assert code == 1 and "Sign-in client" in output and calls == []


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_printing_the_cockpit_variables_needs_no_cf(cf):
    code, output, calls = cf("--print", "new_found_gold", with_cf=False)
    assert code == 0 and calls == []
    names = re.findall(r"S4HC_TENANT_\w+", output)
    assert {"S4HC_TENANT_NEW_FOUND_GOLD_BASE_URL", "S4HC_TENANT_NEW_FOUND_GOLD_USER",
            "S4HC_TENANT_NEW_FOUND_GOLD_PASSWORD"} <= set(names)
    for var in ("BASE_URL", "DESTINATION", "USER_DESTINATION"):
        assert tenants._client_of(f"S4HC_TENANT_NEW_FOUND_GOLD_{var}").lower() == "new_found_gold"
        assert f"S4HC_TENANT_NEW_FOUND_GOLD_{var}" in names


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_without_cf_it_points_at_the_cockpit(cf):
    code, output, calls = cf(stdin="lutron\n", with_cf=False)
    assert code == 1 and "--print" in output and calls == []


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_clearing_a_list_and_a_file_of_its_own(cf):
    code, output, calls = cf(stdin="nhl\n\n\n\n-\n-\nnhl/S4 Access.xlsx\n")
    assert code == 0, output
    assert calls == ["[unset-env][syntax-s4-mcp][S4HC_TENANT_NHL_ALLOWED_USERS]",
                     "[unset-env][syntax-s4-mcp][S4HC_TENANT_NHL_ALLOWED_COMPANY_CODES]",
                     "[set-env][syntax-s4-mcp][S4HC_TENANT_NHL_ACCESS_FILE][nhl/S4 Access.xlsx]",
                     "[restart][syntax-s4-mcp][--strategy][rolling]"]


@pytest.mark.skipif(not BASH, reason="needs bash")
@pytest.mark.parametrize("file", ["../S4 Access.xlsx", "nhl/S4 Access.csv", "nhl/a..b.xlsx", "/etc/x.xlsx"])
def test_a_bad_access_file_path_changes_nothing(cf, file):
    code, output, calls = cf(stdin=f"nhl\n\n\n\n\n\n{file}\n")
    assert code == 1 and "Access file" in output and calls == []


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_the_script_takes_the_hosts_the_server_takes(cf):
    code, output, calls = cf(stdin="nhl\nhttps://my123456-api.s4hana.ondemand.com\n\n\n\n\n\n")
    assert code == 0, output
    assert calls[0] == "[set-env][syntax-s4-mcp][S4HC_TENANT_NHL_BASE_URL][https://my123456-api.s4hana.ondemand.com]"


@pytest.mark.skipif(not BASH, reason="needs bash")
def test_a_private_cloud_client_through_a_destination(cf):
    answers = ["rise", "", "", "", "", "", "", "", "", "RISE_S4_PP"]
    code, output, calls = cf(stdin="\n".join(answers) + "\n")
    assert code == 0, output
    assert calls[0] == "[set-env][syntax-s4-mcp][S4HC_TENANT_RISE_USER_DESTINATION][RISE_S4_PP]"
    code, output, calls = cf(stdin="\n".join(answers[:-2] + ["bad name;", ""]) + "\n")
    assert code == 1 and "Destination" in output and calls == []

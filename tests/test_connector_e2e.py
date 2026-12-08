"""End-to-end: the real server over Streamable HTTP as the Claude connector on BTP. VCAP_SERVICES binds a
made-up XSUAA instance, people sign in with tokens signed by a key generated here, three clients are set by
S4HC_TENANT_* (one by its list, one by the S4 access file read through a fake Microsoft Graph, one whose people
sign in to its S/4HANA themselves), and the S/4HANA side is the fake backend, with fake token endpoints for the
connector's XSUAA and that client's S/4HANA. All of it is injected into the server process via sitecustomize."""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

import connector_kit as kit
import e2e_limits

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.dirname(os.path.abspath(__file__))
PW = {"lutron": secrets.token_urlsafe(16), "nhl": secrets.token_urlsafe(16), "acme": secrets.token_urlsafe(16)}
GRAPH_SECRET = secrets.token_urlsafe(24)
CONNECTOR_SECRET = secrets.token_urlsafe(24)
ACME_TOKEN_URL = "https://acme-api.s4hana.cloud.sap/sap/public/bc/sec/oauth2/token"
TOOLS = {"s4hc_health", "list_company_codes", "list_profit_centers", "list_gl_accounts", "list_cost_centers",
         "get_cost_center_actuals", "cost_center_summary", "fiscal_context", "actuals_breakdown", "cost_center_trend",
         "export_actuals_csv", "describe_service", "s4hc_odata_read", "compare_cost_center_periods",
         "get_cost_center_postings", "get_actual_vs_plan"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


SHIM = """
    import base64, json, os, sys
    sys.path.insert(0, {tests!r})
    import requests, fake_s4hc, connector_kit as kit
    import dotenv  # the developer's .env must not configure the server under test
    dotenv.load_dotenv = lambda *a, **k: False

    JWKS = json.loads({jwks!r})
    WORKBOOK = kit.workbook(kit.ACCESS_ROWS)

    def to_sap(self, url, *args, **kwargs):  # the fake S/4HANA, and what reached it (never a password)
        resp = fake_s4hc.fake_get(self, url, *args, **kwargs)
        call = fake_s4hc.CALLS[-1]
        auth, sent = call["auth"], str(call["headers"].get("Authorization", ""))
        user = auth[0] if isinstance(auth, tuple) else (
            base64.b64decode(sent[6:]).decode().split(":")[0] if sent.startswith("Basic ") else None)
        with open({calls!r}, "a") as f:
            f.write(json.dumps({{"host": call["host"], "user": user, "bearer": sent.startswith("Bearer "),
                                 "service": call["path"].split("/")[5]}}) + "\\n")
        return resp
    requests.Session.get = to_sap

    class Resp:
        def __init__(self, status=200, body=None, content=b""):
            self.status_code, self._body, self.content = status, body, content
        def json(self):
            return self._body
        def raise_for_status(self):
            if self.status_code >= 400:
                raise requests.HTTPError(str(self.status_code))

    GRAPH = "https://graph.microsoft.com/v1.0"
    def get(url, **kwargs):  # the sign-in's keys, Microsoft Graph and SharePoint
        if url == kit.XSUAA_URL + "/token_keys":
            return Resp(body=JWKS)
        if url == GRAPH + "/sites/contoso.sharepoint.com:/sites/S4Access":
            return Resp(body={{"id": "contoso.sharepoint.com,site-1,web-1"}})
        if url == GRAPH + "/sites/contoso.sharepoint.com,site-1,web-1/drive/root:/S4%20Access.xlsx":
            return Resp(body={{"file": {{}}, "size": len(WORKBOOK),
                               "@microsoft.graph.downloadUrl": "https://download.example.com/f"}})
        if url == "https://download.example.com/f":
            return Resp(content=WORKBOOK)
        return Resp(404)
    OWN = json.loads(os.environ["VCAP_SERVICES"])["xsuaa"][0]["credentials"]
    def post(url, data=None, auth=None, **kwargs):  # Microsoft Graph, the connector's XSUAA, acme's S/4HANA
        data = dict(data or {{}})
        if url == kit.XSUAA_URL + "/oauth/token":  # the test signs who opened the link; this hands it back
            ok = auth == (OWN["clientid"], OWN.get("clientsecret")) and data.get("code_verifier")
            return Resp(body={{"access_token": data["code"]}}) if ok else Resp(401, {{"error": "invalid_client"}})
        if url == {acme_token!r}:
            ok = auth is None and data.get("client_id") == "S4_MCP_CONNECTOR" and data.get("code") == "sap-code" \\
                and data.get("code_verifier")
            return Resp(body={{"access_token": "acme-person-token", "expires_in": 3600}}) if ok \\
                else Resp(400, {{"error": "invalid_grant"}})
        return Resp(body={{"access_token": "graph-access", "expires_in": 3600}})
    requests.get, requests.post = get, post
"""


def _start(tmp, env_extra: dict, port: int) -> tuple[subprocess.Popen, str, str]:
    shim, log, calls = tmp / "shim", tmp / "server.log", tmp / "calls.jsonl"
    shim.mkdir()
    (shim / "sitecustomize.py").write_text(textwrap.dedent(SHIM.format(
        tests=TESTS, jwks=json.dumps(kit.jwks()), calls=str(calls), acme_token=ACME_TOKEN_URL)))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("S4HC_", "VCAP_"))}
    env.update({"PYTHONPATH": str(shim), "LOG_LEVEL": "INFO", **env_extra})
    out = open(log, "w")
    proc = subprocess.Popen([sys.executable, "server.py", "--http", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT, text=True)
    return proc, str(log), str(calls)


CONNECTOR_ENV = {
    "S4HC_SIGNIN_INSTANCE": kit.INSTANCE, "VCAP_SERVICES": kit.vcap_services(clientsecret=CONNECTOR_SECRET),
    "VCAP_APPLICATION": json.dumps({"application_uris": [kit.ROUTE]}),
    "S4HC_ACCESS_FILE": "S4 Access.xlsx", "S4HC_ACCESS_SITE": kit.ACCESS_SITE,
    "S4HC_GRAPH_TENANT_ID": "11111111-2222-3333-4444-555555555555",
    "S4HC_GRAPH_CLIENT_ID": "66666666-7777-8888-9999-000000000000", "S4HC_GRAPH_CLIENT_SECRET": GRAPH_SECRET,
    "S4HC_TENANT_LUTRON_BASE_URL": "https://lutron-api.s4hana.cloud.sap", "S4HC_TENANT_LUTRON_USER": "comm_lutron",
    "S4HC_TENANT_LUTRON_PASSWORD": PW["lutron"], "S4HC_TENANT_LUTRON_ALLOWED_USERS": "@example.com",
    "S4HC_TENANT_NHL_BASE_URL": "https://nhl-api.s4hana.cloud.sap", "S4HC_TENANT_NHL_USER": "comm_nhl",
    "S4HC_TENANT_NHL_PASSWORD": PW["nhl"],  # people by the S4 access file only
    # Each person signs in to its S/4HANA; its communication user reads the rest.
    "S4HC_TENANT_ACME_BASE_URL": "https://acme-api.s4hana.cloud.sap", "S4HC_TENANT_ACME_USER": "comm_acme",
    "S4HC_TENANT_ACME_PASSWORD": PW["acme"], "S4HC_TENANT_ACME_ALLOWED_USERS": "ana@example.net, lee@example.net",
    "S4HC_TENANT_ACME_SIGNIN_CLIENT_ID": "S4_MCP_CONNECTOR",
}


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    port = _free_port()
    proc, log, calls = _start(tmp_path_factory.mktemp("connector"), CONNECTOR_ENV, port)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    else:
        proc.kill()
        pytest.fail("server did not start:\n" + open(log).read())
    if proc.poll() is not None:
        pytest.fail("server exited:\n" + open(log).read())
    yield {"url": f"http://127.0.0.1:{port}", "log": log, "calls": calls}
    proc.kill()
    proc.wait(timeout=10)


def http(url, token=None, body=b"{}", method="POST", headers=None):
    req = urllib.request.Request(url, data=body if method == "POST" else None, method=method, headers={
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream", **(headers or {}),
        **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def mcp(server, email, name=None, **args):
    async def run():
        transport = StreamableHttpTransport(server["url"] + "/mcp",
                                            headers={"Authorization": f"Bearer {kit.token(email)}"})
        async with Client(transport) as c:
            if name is None:
                return {t.name: t for t in await c.list_tools()}
            res = await c.call_tool(name, args, raise_on_error=False)
            if res.is_error:
                return {"__error__": res.content[0].text}
            if res.structured_content is not None:
                return res.structured_content.get("result", res.structured_content)
            return json.loads(res.content[0].text)
    return e2e_limits.run(run(), server["log"])


def sap_calls(server) -> list[dict]:
    if not os.path.exists(server["calls"]):
        return []
    with open(server["calls"]) as f:
        return [json.loads(line) for line in f]


# ------------------------------------------------------------ the sign-in

def test_where_to_sign_in(server):
    code, headers, body = http(server["url"] + "/.well-known/oauth-protected-resource/mcp", method="GET")
    meta = json.loads(body)
    assert code == 200 and meta["resource"] == f"https://{kit.ROUTE}/mcp"
    assert meta["authorization_servers"] == [f"{kit.XSUAA_URL}/oauth/token"]
    assert meta["scopes_supported"] == [kit.SCOPE, "openid"]


def test_no_signin_no_entry(server):
    code, headers, _ = http(server["url"] + "/mcp")
    assert code == 401
    assert f'resource_metadata="https://{kit.ROUTE}/.well-known/oauth-protected-resource/mcp"' in \
        headers["www-authenticate"]
    for token in (secrets.token_urlsafe(24), kit.token(key=kit.OTHER_KEY), kit.token(exp_in=-120)):
        assert http(server["url"] + "/mcp", token)[0] == 401
    code, headers, body = http(server["url"] + "/mcp", kit.token(scope=("openid",)))
    assert code == 403 and "S4 MCP Claude" in body.decode()


def test_every_tool_takes_tenant(server):
    tools = mcp(server, "pat@example.com")
    assert set(tools) == TOOLS
    for t in tools.values():
        assert "tenant" in t.input_schema["properties"], t.name


# ------------------------------------------------------------ which client

def test_several_clients_ask(server):
    out = mcp(server, "pat@example.com", "list_company_codes")  # lutron by its list, nhl by the file
    assert out["status"] == "choose_tenant" and out["Tenants"] == ["lutron", "nhl"]
    health = mcp(server, "pat@example.com", "s4hc_health")
    assert health["status"] == "choose_tenant" and health["tenants"] == ["lutron", "nhl"]


def test_the_named_client_with_its_own_user(server):
    before = len(sap_calls(server))
    out = mcp(server, "pat@example.com", "list_company_codes", tenant="nhl")
    assert out["count"] == 2
    calls = sap_calls(server)[before:]
    assert calls and all((c["host"], c["user"], c["bearer"]) == ("nhl-api.s4hana.cloud.sap", "comm_nhl", False)
                         for c in calls)


def test_the_one_client_by_the_file(server):
    before = len(sap_calls(server))
    out = mcp(server, "sam@example.org", "list_cost_centers", company_code="1010")
    assert out["count"] == 3
    assert {c["host"] for c in sap_calls(server)[before:]} == {"nhl-api.s4hana.cloud.sap"}


def test_refusals(server):
    before = len(sap_calls(server))
    out = mcp(server, "kim@example.net", "list_company_codes", tenant="nhl")  # the file's row has expired
    assert "TENANT_NOT_ALLOWED" in out["__error__"]
    out = mcp(server, "sam@example.org", "list_company_codes", tenant="lutron")
    assert "TENANT_NOT_ALLOWED" in out["__error__"] and "S4HC_TENANT_LUTRON_ALLOWED_USERS" in out["__error__"]
    out = mcp(server, "pat@example.com", "list_company_codes", tenant="arhaus")
    assert "UNKNOWN_TENANT" in out["__error__"]
    assert len(sap_calls(server)) == before


def test_one_audit_line_per_call_without_content(server):
    mcp(server, "pat@example.com", "list_company_codes", tenant="lutron")
    time.sleep(0.2)
    log = open(server["log"]).read()
    audit = [line for line in log.splitlines() if "AUDIT " in line]
    assert any("AUDIT user=pat@example.com tenant=lutron tool=list_company_codes outcome=ok" in a for a in audit)
    assert any("AUDIT user=pat@example.com tenant=- tool=list_company_codes outcome=choose_tenant" in a
               for a in audit)
    assert any("AUDIT user=kim@example.net tenant=nhl tool=list_company_codes outcome=failed" in a for a in audit)
    for secret in (*PW.values(), GRAPH_SECRET, CONNECTOR_SECRET, "graph-access", "acme-person-token", "Syntax CA"):
        assert secret not in log


# ------------------------------------------------------------ each person signs in to a client's S/4HANA

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def browse(server, url):
    """What a browser gets for a page of the connector: (status, Location, body), redirects not followed."""
    local = url.replace(f"https://{kit.ROUTE}", server["url"])
    assert local.startswith(server["url"] + "/signin/"), url
    try:
        with urllib.request.build_opener(_NoRedirect).open(local, timeout=10) as resp:
            return resp.status, resp.headers.get("Location"), resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("Location"), err.read().decode()


def _query(url):
    return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}


def sign_in(server, link, opened_by):
    """Open the link, sign in at the connector (as opened_by) and at acme's S/4HANA: the last page."""
    status, to, _ = browse(server, link)
    assert status == 302 and to.startswith(f"{kit.XSUAA_URL}/oauth/authorize?")
    who = _query(to)
    callback = f"https://{kit.ROUTE}/signin/callback?" + urllib.parse.urlencode(
        {"code": kit.token(opened_by), "state": who["state"]})
    status, to, body = browse(server, callback)
    if status != 302:
        return status, body
    assert to.startswith("https://acme.s4hana.cloud.sap/sap/bc/sec/oauth2/authorize?")
    sap = _query(to)
    assert sap["client_id"] == "S4_MCP_CONNECTOR" and sap["code_challenge_method"] == "S256"
    assert sap["redirect_uri"] == f"https://{kit.ROUTE}/signin/callback"
    status, _, body = browse(server, f"https://{kit.ROUTE}/signin/callback?" + urllib.parse.urlencode(
        {"code": "sap-code", "state": sap["state"]}))
    return status, body


def test_a_person_signs_in_to_the_clients_own_sap(server):
    before = len(sap_calls(server))
    out = mcp(server, "ana@example.net", "list_cost_centers", company_code="1010")  # acme: her one client
    assert out["status"] == "sign_in_needed" and out["Tenant"] == "acme"
    assert len(sap_calls(server)) == before  # nothing reached SAP
    link = out["Sign In Link"]
    status, body = sign_in(server, link, "ana@example.net")
    assert status == 200 and "Signed in to acme" in body
    assert browse(server, link)[0] == 400  # the link worked once
    out = mcp(server, "ana@example.net", "list_cost_centers", company_code="1010")
    assert out["count"] == 3
    mcp(server, "ana@example.net", "list_company_codes", tenant="acme")
    calls = sap_calls(server)[before:]
    assert {c["host"] for c in calls} == {"acme-api.s4hana.cloud.sap"}
    je = [c for c in calls if c["service"] == "API_JOURNALENTRYITEMBASIC_SRV"]
    cc = [c for c in calls if c["service"] == "API_COSTCENTER_SRV"]
    assert je and all(c["bearer"] and c["user"] is None for c in je)  # as herself
    assert cc and all(c["user"] == "comm_acme" and not c["bearer"] for c in cc)  # no OAuth there
    time.sleep(0.2)
    log = open(server["log"]).read()
    assert "AUDIT user=ana@example.net tenant=acme tool=signin outcome=signed in" in log
    assert any("tenant=acme tool=list_cost_centers outcome=ok" in line and "sap=person" in line
               for line in log.splitlines())


def test_a_link_opened_by_someone_else_signs_nobody_in(server):
    link = mcp(server, "lee@example.net", "list_company_codes")["Sign In Link"]
    status, body = sign_in(server, link, "ana@example.net")
    assert status == 403 and "made for someone else" in body
    assert mcp(server, "lee@example.net", "list_company_codes")["status"] == "sign_in_needed"


# ------------------------------------------------------------ a misbound sign-in

@pytest.mark.parametrize("services", ["", kit.vcap_services(name="another"), kit.vcap_services(copies=2)])
def test_refuses_to_start_without_its_signin(tmp_path, services):
    proc, log, _ = _start(tmp_path, {**CONNECTOR_ENV, "VCAP_SERVICES": services}, _free_port())
    assert proc.wait(timeout=20) == 1
    assert "Not starting: S4HC_SIGNIN_INSTANCE is s4-mcp-claude-auth" in open(log).read()


def test_refuses_to_start_with_another_signin_too(tmp_path):
    oidc = {"S4HC_OIDC_ISSUER": "https://idp.example.com", "S4HC_OIDC_AUDIENCE": "s4-mcp",
            "S4HC_OIDC_JWKS_URI": "https://idp.example.com/jwks", "S4HC_PUBLIC_URL": f"https://{kit.ROUTE}"}
    proc, log, _ = _start(tmp_path, {**CONNECTOR_ENV, **oidc}, _free_port())
    assert proc.wait(timeout=20) == 2
    assert "can't be combined with" in open(log).read()

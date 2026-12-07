"""Several clients behind one connection (src/s4hc/tenants.py): who may open which client, never guessing
one, each client's own credentials, defaults and data scope, and the audit line per call. Made-up hosts
and people; passwords generated per run."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import secrets

import pytest
from fastmcp.exceptions import ToolError

import connector_kit as kit
import fake_s4hc
from src.s4hc import access_files, connector, dependencies, graph, tenants
from src.s4hc.errors import S4HCError

PW = {name: secrets.token_urlsafe(16) for name in ("lutron", "nhl", "bauer_afs")}


@pytest.fixture(autouse=True)
def _connector(monkeypatch):
    kit.connector_env(monkeypatch)
    for var in ("S4HC_CONNECTOR_USERS", "S4HC_ACCESS_FILE", "S4HC_ACCESS_SITE", "S4HC_GRAPH_TENANT_ID",
                "S4HC_GRAPH_CLIENT_ID", "S4HC_GRAPH_CLIENT_SECRET", "S4HC_ALLOWED_COST_CENTERS",
                "S4HC_ALLOWED_COMPANY_CODES"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(connector, "_fetch_jwks", lambda base: kit.jwks())
    connector._KEYS.clear()
    connector._signin.cache_clear()
    access_files.reset()
    graph.reset()
    kit.tenant_env(monkeypatch, "lutron", "comm_lutron", PW["lutron"], allowed="@example.com")
    kit.tenant_env(monkeypatch, "nhl", "comm_nhl", PW["nhl"], allowed="pat@example.com, lee@example.org")
    yield
    connector._signin.cache_clear()


@contextlib.contextmanager
def in_call(tenant=None, person=""):
    t, p = tenants.CURRENT.set(tenant), tenants.PERSON.set(person)
    try:
        yield
    finally:
        tenants.CURRENT.reset(t)
        tenants.PERSON.reset(p)


def run_middleware(ctx, name, args, call_next=None):
    from src.s4hc.governance import AuditAndRateLimitMiddleware

    class Msg:
        pass

    class MC:
        pass

    msg, mc = Msg(), MC()
    msg.name, msg.arguments = name, args
    mc.message, mc.fastmcp_context = msg, ctx
    seen = {}

    async def remember(_):
        seen.update(tenant=tenants.current(), person=tenants.PERSON.get())
        return call_next(ctx) if call_next else "ok"

    return asyncio.run(AuditAndRateLimitMiddleware().on_call_tool(mc, remember)), seen


# ------------------------------------------------------------ choosing the client

def test_configured_from_env_only():
    found = tenants.configured()
    assert set(found) == {"lutron", "nhl"}
    lutron = found["lutron"]
    assert lutron.base_url == "https://lutron-api.s4hana.cloud.sap" and lutron.user == "comm_lutron"
    assert lutron.allowed == ("@example.com",) and not lutron.missing
    assert PW["lutron"] not in repr(lutron)


def test_the_one_client_you_may_use_is_used():
    assert tenants.select(kit.signed_in("kim@example.com"), None).name == "lutron"  # @example.com: lutron only


def test_several_clients_ask_never_guess():
    with pytest.raises(tenants.TenantChoiceNeeded) as exc:
        tenants.select(kit.signed_in("pat@example.com"), None)
    assert exc.value.answer["status"] == "choose_tenant" and exc.value.answer["Tenants"] == ["lutron", "nhl"]
    assert tenants.select(kit.signed_in("pat@example.com"), None, ask=False) is None
    assert tenants.select(kit.signed_in("pat@example.com"), "NHL").name == "nhl"


def test_no_client_yet():
    with pytest.raises(S4HCError, match="NO_TENANT"):
        tenants.select(kit.signed_in("sam@example.net"), None)


def test_a_client_you_are_not_on_is_refused():
    with pytest.raises(S4HCError, match="TENANT_NOT_ALLOWED") as exc:
        tenants.select(kit.signed_in("kim@example.com"), "nhl")
    assert "S4HC_TENANT_NHL_ALLOWED_USERS" in str(exc.value) and PW["nhl"] not in str(exc.value)


def test_an_unknown_client():
    with pytest.raises(S4HCError, match="UNKNOWN_TENANT"):
        tenants.select(kit.signed_in("pat@example.com"), "arhaus")


def test_names_as_people_write_them(monkeypatch):
    kit.tenant_env(monkeypatch, "bauer_afs", "comm_bauer", PW["bauer_afs"], allowed="@example.com")
    assert tenants.select(kit.signed_in("kim@example.com"), "Bauer AFS").name == "bauer_afs"
    assert tenants.select(kit.signed_in("kim@example.com"), " bauer-afs ").name == "bauer_afs"


def test_not_signed_in_opens_nothing():
    for ctx in (kit.Ctx({}), kit.Ctx({"Authorization": "Bearer " + secrets.token_urlsafe(24)}),
                kit.signed_in("pat@example.com", scope=("openid",))):  # signed in, but without the role
        with pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
            tenants.select(ctx, "lutron")


@pytest.mark.parametrize("var, value, missing", [
    ("PASSWORD", "", "S4HC_TENANT_LUTRON_PASSWORD"),
    ("USER", "", "S4HC_TENANT_LUTRON_USER"),
    ("BASE_URL", "https://lutron.example.com", "S4HC_TENANT_LUTRON_BASE_URL"),  # not an SAP API host
    ("BASE_URL", "https://lutron-api.s4hana.cloud.sap/sap/opu", "S4HC_TENANT_LUTRON_BASE_URL"),
    ("BASE_URL", "http://lutron-api.s4hana.cloud.sap", "S4HC_TENANT_LUTRON_BASE_URL"),
])
def test_a_half_set_client_says_what_is_missing(monkeypatch, var, value, missing):
    monkeypatch.setenv(f"S4HC_TENANT_LUTRON_{var}", value)
    with pytest.raises(S4HCError, match="NOT_CONFIGURED") as exc:
        tenants.select(kit.signed_in("kim@example.com"), "lutron")
    assert missing in str(exc.value)


def test_off_elsewhere(monkeypatch):
    """GenAI Studio and any other HTTP deployment: tenant is refused and nothing else changes."""
    monkeypatch.delenv("S4HC_SIGNIN_INSTANCE")
    ctx = kit.Ctx({})
    assert tenants.mode(ctx) == "off" and tenants.select(ctx, None) is None
    with pytest.raises(S4HCError, match="NOT_CONFIGURED"):
        tenants.select(ctx, "lutron")
    assert dependencies.resolve_connection(ctx).source == "env"


def test_local_mcp_opens_every_client_by_name(monkeypatch):
    monkeypatch.delenv("S4HC_SIGNIN_INSTANCE")
    ctx = kit.Ctx(http=False)
    assert tenants.mode(ctx) == "local"
    assert tenants.select(ctx, None) is None  # the server's own S4HC_BASE_URL, as before
    assert tenants.select(ctx, "nhl").name == "nhl"
    assert tenants.names_for(ctx) == ["lutron", "nhl"]
    with pytest.raises(S4HCError, match="UNKNOWN_TENANT"):
        tenants.select(ctx, "arhaus")


# ------------------------------------------------------------ the connection

def test_a_client_is_reached_with_its_own_credentials():
    lutron = tenants.configured()["lutron"]
    with in_call(lutron, "pat@example.com"):
        conn = dependencies.resolve_connection(kit.signed_in("pat@example.com"))
    assert (conn.base_url, conn.user, conn.password, conn.source, conn.tenant) == \
        ("https://lutron-api.s4hana.cloud.sap", "comm_lutron", PW["lutron"], "tenant", "lutron")


def test_on_the_connector_nothing_else_reaches_sap():
    ctx = kit.signed_in("pat@example.com")
    with pytest.raises(S4HCError, match="NO_TENANT"):  # never the server's own communication user
        dependencies.resolve_connection(ctx)
    lutron = tenants.configured()["lutron"]
    headers = {"x-s4hc-base-url": "https://other-api.s4hana.cloud.sap", "x-s4hc-user": "x",
               "x-s4hc-password": secrets.token_urlsafe(12)}
    with in_call(lutron, "pat@example.com"), pytest.raises(S4HCError, match="NOT_CONFIGURED"):
        dependencies.resolve_connection(kit.signed_in("pat@example.com", headers=headers))


def test_defaults_and_scope_are_the_clients_own(monkeypatch):
    monkeypatch.setenv("S4HC_ALLOWED_COST_CENTERS", "CC100")  # the server's own: never another client's
    kit.tenant_env(monkeypatch, "nhl", "comm_nhl", PW["nhl"], allowed="pat@example.com", LEDGER="2L",
                   ALLOWED_COST_CENTERS="CC300")
    ctx = kit.signed_in("pat@example.com", headers={"x-s4hc-ledger": "9L"})
    with in_call(tenants.configured()["lutron"], "pat@example.com"):
        assert dependencies.get_defaults(ctx).ledger == "0L"
    with in_call(tenants.configured()["nhl"], "pat@example.com"):
        assert dependencies.get_defaults(ctx).ledger == "2L"


def test_each_person_has_their_own_rate_limit():
    lutron, ctx = tenants.configured()["lutron"], kit.signed_in("pat@example.com")
    with in_call(lutron, "pat@example.com"):
        pat = dependencies.rate_limit_key(ctx)
    with in_call(lutron, "kim@example.com"):
        kim = dependencies.rate_limit_key(ctx)
    assert pat[1] and kim[1] and pat[0] != kim[0]


# ------------------------------------------------------------ a whole call, through the audit middleware

def _basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def test_a_call_reaches_the_named_client_and_nothing_else(tool, caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp.audit")
    ctx = kit.signed_in("pat@example.com")
    out, seen = run_middleware(ctx, "list_company_codes", {"tenant": "nhl"},
                               lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    assert seen["tenant"].name == "nhl" and seen["person"] == "pat@example.com"
    assert out["count"] == 2
    assert fake_s4hc.CALLS and {c["host"] for c in fake_s4hc.CALLS} == {"nhl-api.s4hana.cloud.sap"}
    for c in fake_s4hc.CALLS:
        sent = c["auth"] or c["headers"].get("Authorization")
        assert sent in (("comm_nhl", PW["nhl"]), _basic("comm_nhl", PW["nhl"]))  # never the sign-in token
        assert "Bearer" not in str(c["headers"])
    assert tenants.current() is None and tenants.PERSON.get() == ""  # nothing leaks into the next call
    line = next(r.getMessage() for r in caplog.records if r.getMessage().startswith("AUDIT"))
    assert line.startswith("AUDIT user=pat@example.com tenant=nhl tool=list_company_codes outcome=ok ")
    assert PW["nhl"] not in caplog.text and "Syntax CA" not in caplog.text  # never a secret or the content


def test_the_clients_scope_applies(tool, monkeypatch):
    monkeypatch.setenv("S4HC_ALLOWED_COST_CENTERS", "CC100")
    kit.tenant_env(monkeypatch, "nhl", "comm_nhl", PW["nhl"], allowed="pat@example.com",
                   ALLOWED_COST_CENTERS="CC300")
    out, _ = run_middleware(kit.signed_in("pat@example.com"), "list_cost_centers", {"tenant": "nhl"},
                            lambda c, fn=tool("list_cost_centers"): fn(ctx=c))
    assert [c["CostCenter"] for c in out["cost_centers"]] == ["CC300"]


def test_several_clients_answer_choose_tenant(caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp.audit")
    out, seen = run_middleware(kit.signed_in("pat@example.com"), "list_company_codes", {})
    assert not seen  # the tool didn't run
    assert out.structured_content["status"] == "choose_tenant"
    assert out.structured_content["Tenants"] == ["lutron", "nhl"]
    assert "outcome=choose_tenant" in caplog.text and not fake_s4hc.CALLS


def test_a_refusal_is_audited(caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp.audit")
    with pytest.raises(S4HCError, match="TENANT_NOT_ALLOWED") as exc:
        run_middleware(kit.signed_in("kim@example.com"), "list_company_codes", {"tenant": "nhl"})
    # a ToolError too: FastMCP returns it to Claude as the tool's error, never as "Internal server error"
    assert isinstance(exc.value, ToolError) and exc.value.code == "TENANT_NOT_ALLOWED"
    assert "AUDIT user=kim@example.com tenant=nhl tool=list_company_codes outcome=failed (S4HCError)" in caplog.text
    with pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        run_middleware(kit.Ctx({}), "list_company_codes", {"tenant": "nhl; drop"})
    assert "AUDIT user=not signed in tenant=? tool=list_company_codes" in caplog.text  # never free text
    assert not fake_s4hc.CALLS


def test_health_lists_your_clients_instead_of_asking(tool):
    out, seen = run_middleware(kit.signed_in("pat@example.com"), "s4hc_health", {},
                               lambda c, fn=tool("s4hc_health"): fn(ctx=c))
    assert seen["tenant"] is None
    assert out["status"] == "choose_tenant" and out["tenants"] == ["lutron", "nhl"]
    out, _ = run_middleware(kit.signed_in("sam@example.net"), "s4hc_health", {},
                            lambda c, fn=tool("s4hc_health"): fn(ctx=c))
    assert out["status"] == "no_tenant" and out["tenants"] == []
    out, _ = run_middleware(kit.signed_in("pat@example.com"), "s4hc_health", {"tenant": "lutron"},
                            lambda c, fn=tool("s4hc_health"): fn(ctx=c))
    assert out["status"] == "configured" and out["tenant"] == "lutron" and "lutron" in out["tenants"]
    assert PW["lutron"] not in str(out)


def test_the_connector_is_never_local():
    ctx = kit.Ctx(http=False)  # a call that reached the tools without an HTTP request
    assert tenants.mode(ctx) == "connector" and tenants.names_for(ctx) == []
    with pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        tenants.select(ctx, "lutron")


def test_sign_in_and_access_checks_run_off_the_event_loop(monkeypatch):
    import threading

    loop_thread, seen = threading.get_ident(), {}
    real_email, real_select = tenants.caller_email, tenants.select

    def email(ctx):
        seen["email"] = threading.get_ident()
        return real_email(ctx)

    def select(ctx, name, ask=True):
        seen["select"], seen["person"] = threading.get_ident(), tenants.PERSON.get()
        return real_select(ctx, name, ask=ask)

    monkeypatch.setattr(tenants, "caller_email", email)
    monkeypatch.setattr(tenants, "select", select)
    run_middleware(kit.signed_in("pat@example.com"), "list_company_codes", {"tenant": "nhl"})
    assert seen["email"] != loop_thread and seen["select"] != loop_thread
    assert seen["person"] == "pat@example.com"  # the verified person reaches the worker thread


def test_startup_says_what_isnt_set_up(monkeypatch, caplog):
    import server

    caplog.set_level(logging.INFO, logger="s4hc-mcp")
    monkeypatch.setenv("S4HC_TENANT_NHL_PASSWORD", "")
    monkeypatch.setenv("S4HC_TENANT_LUTRON_ACCESS_FILE", "lutron/S4 Access.xlsx")  # and no Graph app
    monkeypatch.setenv("S4HC_ALLOWED_COST_CENTERS", "CC100")  # each client has its own scope here
    server._connector_check(connector.signin())  # conftest leaves S4HC_BASE_URL / USER / PASSWORD set
    assert "Claude connector sign-in: https://s4-test.authentication.example.com" in caplog.text
    assert "Client nhl is not fully set up: S4HC_TENANT_NHL_PASSWORD not set" in caplog.text
    assert "Client lutron has an access file, but S4HC_GRAPH_* / S4HC_ACCESS_SITE are not set" in caplog.text
    assert "Not used on the Claude connector: S4HC_BASE_URL, S4HC_USER, S4HC_PASSWORD" in caplog.text
    assert "S4HC_ALLOWED_COST_CENTERS" in caplog.text
    assert PW["lutron"] not in caplog.text


def test_a_misnamed_client_says_how_to_name_it(monkeypatch):
    kit.tenant_env(monkeypatch, "bauer__afs", "comm_bauer", PW["bauer_afs"], allowed="@example.com")
    with pytest.raises(S4HCError, match="NOT_CONFIGURED") as exc:
        tenants.select(kit.signed_in("kim@example.com"), "bauer_afs")
    assert "rename to S4HC_TENANT_BAUER_AFS_*" in str(exc.value)


def test_calls_naming_no_client_are_limited_per_person():
    ctx = kit.signed_in("pat@example.com")
    with in_call(None, "pat@example.com"):
        pat = dependencies.rate_limit_key(ctx)
    with in_call(None, "kim@example.com"):
        kim = dependencies.rate_limit_key(ctx)
    assert pat[1] and kim[1] and pat[0] != kim[0] and "unresolved" not in (pat[0], kim[0])

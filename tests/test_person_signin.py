"""Each person signs in to a client's own S/4HANA through the connector (src/s4hc/person_signin.py): the link
Claude shows, the check of who opened it at the connector's sign-in, S/4HANA's sign-in with PKCE, the person's
token where it reaches and the communication user elsewhere, renewal, and what is never shown or logged.
The connector's XSUAA and the client's S/4HANA token endpoint are fakes; made-up hosts and people; secrets
generated per run."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.testclient import TestClient

import connector_kit as kit
import fake_s4hc
from src.s4hc import access_files, connector, dependencies, graph, person_signin, tenants
from src.s4hc.errors import S4HCError

SECRET = secrets.token_urlsafe(24)  # the connector's binding secret
PW = secrets.token_urlsafe(16)  # acme's communication user
OAUTH_CLIENT = "S4_MCP_CONNECTOR"
TOKEN_URL = "https://acme-api.s4hana.cloud.sap/sap/public/bc/sec/oauth2/token"
AUTHORIZE_URL = "https://acme.s4hana.cloud.sap/sap/bc/sec/oauth2/authorize"
SCOPES = ["API_JOURNALENTRYITEMBASIC_SRV_0001", "API_GLACCOUNTINCHARTOFACCOUNTS_SRV_0001", "API_GLACCOUNTLINEITEM_0001"]


class Resp:
    def __init__(self, status: int, body: dict | None = None) -> None:
        self.status_code, self._body = status, body

    def json(self):
        if self._body is None:
            raise ValueError("no JSON")
        return self._body


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


class Servers:
    """The connector's XSUAA and acme's S/4HANA token endpoint."""

    def __init__(self) -> None:
        self.posts: list[dict] = []
        self.who: dict[str, str] = {}  # an XSUAA code -> who signed in there
        self.challenges: dict[str, str] = {}  # where -> the PKCE challenge the authorize step was sent
        self.sap_body: dict = {}
        self.refresh: Resp | None = None
        self.issued = 0

    def post(self, url, data=None, auth=None, **kwargs):
        data = dict(data or {})
        self.posts.append({"url": url, "data": data, "auth": auth})
        if url == f"{kit.XSUAA_URL}/oauth/token":
            if auth != (kit.CLIENT_ID, SECRET) or data.get("code") not in self.who \
                    or _challenge(data.get("code_verifier", "")) != self.challenges.get("xsuaa"):
                return Resp(401, {"error": "invalid_grant"})
            return Resp(200, {"access_token": kit.token(self.who[data["code"]]), "token_type": "bearer"})
        if url == TOKEN_URL:
            if auth is not None or data.get("client_id") != OAUTH_CLIENT:  # a public client: no secret, ever
                return Resp(401, {"error": "invalid_client"})
            if data.get("grant_type") == "refresh_token":
                return self.refresh or Resp(400, {"error": "invalid_grant"})
            if data.get("code") != "sap-code" or _challenge(data.get("code_verifier", "")) != self.challenges.get("sap"):
                return Resp(400, {"error": "invalid_grant"})
            self.issued += 1
            return Resp(200, {"access_token": f"acme-person-{self.issued}-{secrets.token_hex(8)}",
                              "refresh_token": "acme-refresh-" + secrets.token_hex(8), "expires_in": 3600,
                              "scope": " ".join(SCOPES), **self.sap_body})
        raise AssertionError(f"unexpected POST to {url}")


@pytest.fixture
def servers(monkeypatch):
    kit.connector_env(monkeypatch, VCAP_SERVICES=kit.vcap_services(clientsecret=SECRET))
    for var in ("S4HC_CONNECTOR_USERS", "S4HC_ACCESS_FILE", "S4HC_ACCESS_SITE", "S4HC_GRAPH_TENANT_ID",
                "S4HC_GRAPH_CLIENT_ID", "S4HC_GRAPH_CLIENT_SECRET", "S4HC_ALLOWED_COST_CENTERS",
                "S4HC_ALLOWED_COMPANY_CODES", "S4HC_PUBLIC_URL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(connector, "_fetch_jwks", lambda base: kit.jwks())
    connector._KEYS.clear()
    connector._signin.cache_clear()
    access_files.reset()
    graph.reset()
    for store in (person_signin._SIGNINS, person_signin._USED, person_signin._RENEWING):
        store.clear()
    kit.tenant_env(monkeypatch, "acme", "comm_acme", PW, allowed="@example.com", SIGNIN_CLIENT_ID=OAUTH_CLIENT)
    s = Servers()
    monkeypatch.setattr(person_signin.requests, "post", s.post)
    yield s
    connector._signin.cache_clear()


def acme() -> tenants.Tenant:
    return tenants.configured()["acme"]


def gate() -> TestClient:
    async def downstream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"through"})
    return TestClient(connector.ConnectorAuthMiddleware(downstream), base_url=f"https://{kit.ROUTE}",
                      follow_redirects=False)


def _path(url: str) -> str:
    parts = urlsplit(url)
    assert f"{parts.scheme}://{parts.netloc}" == f"https://{kit.ROUTE}"
    return parts.path + (f"?{parts.query}" if parts.query else "")


def open_link(client, servers, link: str, opened_by: str = "pat@example.com"):
    """The person opens the link: the connector's sign-in sends them back with a code. The response to that."""
    r = client.get(_path(link))
    assert r.status_code == 302, r.text
    to = urlsplit(r.headers["location"])
    q = {k: v[0] for k, v in parse_qs(to.query).items()}
    assert f"{to.scheme}://{to.netloc}{to.path}" == f"{kit.XSUAA_URL}/oauth/authorize"
    assert q["client_id"] == kit.CLIENT_ID and q["redirect_uri"] == f"https://{kit.ROUTE}/signin/callback"
    assert q["code_challenge_method"] == "S256" and q["scope"] == f"{kit.SCOPE} openid"
    servers.challenges["xsuaa"] = q["code_challenge"]
    code = "who-" + secrets.token_hex(4)
    servers.who[code] = opened_by
    return client.get("/signin/callback", params={"code": code, "state": q["state"]}), q["state"]


def finish_at_sap(client, servers, response, **back):
    """S/4HANA's sign-in sends the person back."""
    assert response.status_code == 302, response.text
    to = urlsplit(response.headers["location"])
    q = {k: v[0] for k, v in parse_qs(to.query).items()}
    assert f"{to.scheme}://{to.netloc}{to.path}" == AUTHORIZE_URL
    assert q["client_id"] == OAUTH_CLIENT and q["redirect_uri"] == f"https://{kit.ROUTE}/signin/callback"
    assert q["code_challenge_method"] == "S256" and q["scope"].split() == SCOPES
    servers.challenges["sap"] = q["code_challenge"]
    return client.get("/signin/callback", params={"state": q["state"], **(back or {"code": "sap-code"})}), q["state"]


def sign_in(servers, email: str = "pat@example.com"):
    client = gate()
    link = person_signin.needed(email, acme())["Sign In Link"]
    checked, _ = open_link(client, servers, link, email)
    done, _ = finish_at_sap(client, servers, checked)
    assert done.status_code == 200 and "Signed in to acme" in done.text
    return client, link


def run_middleware(ctx, name, args, call_next=None):
    from src.s4hc.governance import AuditAndRateLimitMiddleware

    msg = type("Msg", (), {"name": name, "arguments": args})()
    mc = type("MC", (), {"message": msg, "fastmcp_context": ctx})()

    async def run_tool(_):
        return call_next(ctx) if call_next else "ok"

    return asyncio.run(AuditAndRateLimitMiddleware().on_call_tool(mc, run_tool))


# ------------------------------------------------------------ the settings

def test_settings_default_from_the_api_host(servers):
    t = acme()
    assert t.signin and not t.missing
    assert (t.signin_authorize_url, t.signin_token_url) == (AUTHORIZE_URL, TOKEN_URL)
    assert list(t.signin_scopes) == SCOPES
    assert t.person_services == {"API_JOURNALENTRYITEMBASIC_SRV", "API_GLACCOUNTINCHARTOFACCOUNTS_SRV",
                                 "API_GLACCOUNTLINEITEM"}
    assert t.user == "comm_acme"  # still read for the services a person's sign-in can't reach


@pytest.mark.parametrize("var,value,missing", [
    ("SIGNIN_TOKEN_URL", "http://acme-api.s4hana.cloud.sap/token", "S4HC_TENANT_ACME_SIGNIN_TOKEN_URL"),
    ("SIGNIN_AUTHORIZE_URL", "https://acme.s4hana.cloud.sap/authorize?x=1", "S4HC_TENANT_ACME_SIGNIN_AUTHORIZE_URL"),
    ("SIGNIN_SCOPES", "API_X_0001 <script>", "S4HC_TENANT_ACME_SIGNIN_SCOPES"),
    ("SIGNIN_CLIENT_ID", "two words", "S4HC_TENANT_ACME_SIGNIN_CLIENT_ID"),
])
def test_bad_settings_say_what_is_missing(servers, monkeypatch, var, value, missing):
    monkeypatch.setenv(f"S4HC_TENANT_ACME_{var}", value)
    assert any(m.startswith(missing) for m in acme().missing)


def test_scopes_name_the_services_read_as_the_person(servers, monkeypatch):
    monkeypatch.setenv("S4HC_TENANT_ACME_SIGNIN_SCOPES", "API_JOURNALENTRYITEMBASIC_SRV_0001, API_COMPANYCODE_SRV_0001")
    assert acme().person_services == {"API_JOURNALENTRYITEMBASIC_SRV", "API_COMPANYCODE_SRV"}


# ------------------------------------------------------------ the link and the sign-in

def test_a_link_that_cant_be_built_is_audited_as_a_failure(servers, tool, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp.audit")
    monkeypatch.setenv("VCAP_APPLICATION", '{"application_uris": ["a.example.com", "b.example.com"]}')
    with pytest.raises(S4HCError, match="NOT_CONFIGURED"):
        run_middleware(kit.signed_in("pat@example.com"), "list_company_codes", {"tenant": "acme"},
                       lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    assert "tool=list_company_codes outcome=failed" in caplog.text and "outcome=sign_in_needed" not in caplog.text


def test_a_call_without_a_signin_gets_a_link_and_reaches_nothing(servers, tool, caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp.audit")
    out = run_middleware(kit.signed_in("pat@example.com"), "list_company_codes", {"tenant": "acme"},
                         lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    answer = out.structured_content
    assert answer["status"] == "sign_in_needed" and answer["Tenant"] == "acme"
    assert answer["Sign In Link"].startswith(f"https://{kit.ROUTE}/signin/start/")
    assert "never ask for their SAP password" in answer["message"]
    assert not fake_s4hc.CALLS and not servers.posts
    assert "AUDIT user=pat@example.com tenant=acme tool=list_company_codes outcome=sign_in_needed" in caplog.text
    assert "sap=person" in caplog.text


def test_signed_in_the_person_reaches_their_services_and_the_communication_user_the_rest(servers, tool, caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp")
    sign_in(servers)
    token = person_signin.token_for("pat@example.com", acme())
    assert token and token.startswith("acme-person-")
    ctx = kit.signed_in("pat@example.com")
    out = run_middleware(ctx, "list_company_codes", {"tenant": "acme"},
                         lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    assert out["count"] == 2
    out = run_middleware(ctx, "list_cost_centers", {"tenant": "acme", "company_code": "1010"},
                         lambda c, fn=tool("list_cost_centers"): fn(ctx=c))
    assert out["count"] == 3
    basic = "Basic " + base64.b64encode(f"comm_acme:{PW}".encode()).decode()
    by_service = {}
    for c in fake_s4hc.CALLS:
        assert c["host"] == "acme-api.s4hana.cloud.sap"
        by_service.setdefault(c["path"].split("/")[5], set()).add(c["headers"].get("Authorization"))
    assert by_service["API_JOURNALENTRYITEMBASIC_SRV"] == {f"Bearer {token}"}  # as the person
    assert by_service["API_COSTCENTER_SRV"] == {basic}  # no OAuth on SAP_COM_0087: the communication user
    assert "sap=person" in caplog.text and "AUDIT user=pat@example.com tenant=acme tool=signin outcome=signed in" \
        in caplog.text
    # The exchanges: the connector's secret only at its own sign-in; S/4HANA's as a public client.
    xsuaa, sap = servers.posts
    assert xsuaa["auth"] == (kit.CLIENT_ID, SECRET) and sap["auth"] is None and "client_secret" not in sap["data"]


def test_someone_elses_signin_is_never_used(servers, tool):
    sign_in(servers, "pat@example.com")
    out = run_middleware(kit.signed_in("lee@example.com"), "list_company_codes", {"tenant": "acme"},
                         lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    assert out.structured_content["status"] == "sign_in_needed" and not fake_s4hc.CALLS


def test_a_forwarded_link_signs_nobody_in(servers, caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp.audit")
    client = gate()
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    checked, _ = open_link(client, servers, link, opened_by="lee@example.com")
    assert checked.status_code == 403 and "made for someone else" in checked.text
    assert not person_signin._SIGNINS
    assert "outcome=refused (the link was opened by someone else)" in caplog.text
    checked, _ = open_link(client, servers, link)  # the person it was made for still can
    done, _ = finish_at_sap(client, servers, checked)
    assert done.status_code == 200 and person_signin.signed_in("pat@example.com", acme())


def test_without_the_connectors_role_the_link_goes_nowhere(servers, monkeypatch):
    client = gate()
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    original = kit.token  # what the connector's sign-in gives back: a person without its role
    monkeypatch.setattr(kit, "token", lambda email, **kw: original(email, scope=("openid",), **kw))
    checked, _ = open_link(client, servers, link)
    assert checked.status_code == 403 and "S4 MCP Claude" in checked.text and not person_signin._SIGNINS


def test_links_and_states_work_once(servers):
    client, link = sign_in(servers)
    again = client.get(_path(link))
    assert again.status_code == 400 and "work any more" in again.text
    # the steps in between, replayed
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    checked, who_state = open_link(client, servers, link)
    done, sap_state = finish_at_sap(client, servers, checked)
    assert done.status_code == 200
    for state in (who_state, sap_state):
        assert client.get("/signin/callback", params={"code": "sap-code", "state": state}).status_code == 400


@pytest.mark.parametrize("change", ["tampered", "a state as a link", "expired"])
def test_a_broken_or_old_link_does_nothing(servers, monkeypatch, change):
    client = gate()
    sealed = person_signin.needed("pat@example.com", acme())["Sign In Link"].rsplit("/", 1)[1]
    if change == "tampered":
        sealed = sealed[:-6] + ("A" if sealed[-6] != "A" else "B") + sealed[-5:]
    elif change == "a state as a link":
        sealed = person_signin._seal("who", e="pat@example.com", t="acme", n="x", v="y", r="z")
    else:
        now = person_signin._now()
        monkeypatch.setattr(person_signin, "_now", lambda: now + person_signin.LINK_TTL + 5)
    r = client.get(f"/signin/start/{sealed}")
    assert r.status_code == 400 and not servers.posts


def test_sap_saying_no_is_shown_as_text(servers):
    client = gate()
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    checked, _ = open_link(client, servers, link)
    refused, _ = finish_at_sap(client, servers, checked, error="access_denied",
                               error_description="<script>alert(1)</script> no role")
    assert refused.status_code == 403 and "<script>" not in refused.text and "&lt;script&gt;" in refused.text
    assert not person_signin._SIGNINS


def test_a_signin_without_permission_for_the_services_is_not_kept(servers):
    servers.sap_body = {"scope": "SOMETHING_ELSE_0001"}
    client = gate()
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    checked, _ = open_link(client, servers, link)
    done, _ = finish_at_sap(client, servers, checked)
    assert done.status_code == 403 and "business role" in done.text and not person_signin._SIGNINS


def test_without_the_connectors_secret_no_link_works(servers, monkeypatch):
    monkeypatch.setenv("VCAP_SERVICES", kit.vcap_services())
    client = gate()
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    checked, _ = open_link(client, servers, link)
    assert checked.status_code == 500 and not person_signin._SIGNINS


def test_someone_taken_off_the_client_meanwhile(servers, monkeypatch):
    client = gate()
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    monkeypatch.setenv("S4HC_TENANT_ACME_ALLOWED_USERS", "lee@example.com")
    checked, _ = open_link(client, servers, link)
    assert checked.status_code == 403 and not person_signin._SIGNINS


def test_the_pages_are_not_kept_framed_or_referred(servers):
    client, link = sign_in(servers)
    for r in (client.get(_path(link)), client.get("/signin/callback")):
        assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
        assert "default-src 'none'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
    assert client.post("/signin/callback").status_code == 405
    assert client.get("/signin/elsewhere").status_code == 404


# ------------------------------------------------------------ keeping and renewing

def test_renewing_a_signin(servers, monkeypatch):
    sign_in(servers)
    key = person_signin._store_key("pat@example.com", "acme")
    person_signin._SIGNINS[key]["expires"] = person_signin._now() + 10  # about to run out
    servers.refresh = Resp(200, {"access_token": "acme-renewed", "expires_in": 3600})
    assert person_signin.token_for("pat@example.com", acme()) == "acme-renewed"
    renewal = servers.posts[-1]
    assert renewal["data"]["grant_type"] == "refresh_token" and renewal["data"]["client_id"] == OAUTH_CLIENT
    assert renewal["auth"] is None
    assert person_signin._SIGNINS[key]["refresh"]  # the refresh token kept when S/4HANA sends no new one


def test_sap_down_keeps_the_signin_and_refused_forgets_it(servers):
    sign_in(servers)
    key = person_signin._store_key("pat@example.com", "acme")
    person_signin._SIGNINS[key]["expires"] = person_signin._now() - 1
    servers.refresh = Resp(503)
    with pytest.raises(S4HCError, match="SAP_UNAVAILABLE"):
        person_signin.token_for("pat@example.com", acme())
    assert person_signin.signed_in("pat@example.com", acme())
    servers.refresh = Resp(400, {"error": "invalid_grant"})
    assert person_signin.token_for("pat@example.com", acme()) is None
    assert not person_signin.signed_in("pat@example.com", acme())


@pytest.mark.parametrize("var,value", [("SIGNIN_CLIENT_ID", "ANOTHER_CLIENT"),
                                       ("SIGNIN_SCOPES", " ".join(SCOPES + ["API_COMPANYCODE_SRV_0001"]))])
def test_a_changed_client_needs_a_new_signin(servers, monkeypatch, var, value):
    sign_in(servers)
    monkeypatch.setenv(f"S4HC_TENANT_ACME_{var}", value)
    assert person_signin.token_for("pat@example.com", acme()) is None


@pytest.mark.parametrize("path,person", [
    ("/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/A_JournalEntryItemBasic", True),
    ("/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/$metadata", True),
    ("/sap/opu/odata/sap/api_glaccountlineitem/GLAccountLineItem", True),
    ("/sap/opu/odata/sap/API_COSTCENTER_SRV/A_CostCenter", False),
    ("/sap/opu/odata/sap/API_FINPLANNINGENTRYITEM_SRV/$metadata", False),
    ("/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRVX/A_X", False),
    ("/sap/opu/odata/API_JOURNALENTRYITEMBASIC_SRV", False),
    ("/other/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/A_X", False),
    ("/", False),
])
def test_which_requests_go_as_the_person(servers, path, person):
    from src.s4hc.client import PersonAuth
    auth = PersonAuth(lambda: {"Authorization": "Bearer t"}, acme().person_services, "u", "p", lambda: None, "acme")
    assert auth.covers(path) is person


def test_sap_no_longer_accepting_a_signin_forgets_it(servers, tool):
    sign_in(servers)
    fake_s4hc.STATE["valid_bearers"] = {"something-else"}
    ctx = kit.signed_in("pat@example.com")
    with pytest.raises(Exception, match="no longer accepts your sign-in"):
        run_middleware(ctx, "list_company_codes", {"tenant": "acme"},
                       lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    assert not person_signin.signed_in("pat@example.com", acme())
    out = run_middleware(ctx, "list_company_codes", {"tenant": "acme"},
                         lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    assert out.structured_content["status"] == "sign_in_needed"


def test_no_token_code_or_secret_is_logged_or_shown(servers, tool, caplog):
    caplog.set_level(logging.DEBUG, logger="s4hc-mcp")
    client, link = sign_in(servers)
    token = person_signin.token_for("pat@example.com", acme())
    refresh = person_signin._SIGNINS[person_signin._store_key("pat@example.com", "acme")]["refresh"]
    run_middleware(kit.signed_in("pat@example.com"), "list_company_codes", {"tenant": "acme"},
                   lambda c, fn=tool("list_company_codes"): fn(ctx=c))
    ours = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("s4hc-mcp"))
    assert "AUDIT user=pat@example.com tenant=acme tool=signin outcome=signed in" in ours
    pages = client.get(_path(link)).text + client.get("/signin/callback").text
    for value in (token, refresh, SECRET, PW, "sap-code"):
        assert value not in ours and value not in pages


# ------------------------------------------------------------ elsewhere

def test_health_says_which_clients_need_a_signin(servers, tool, monkeypatch):
    kit.tenant_env(monkeypatch, "nhl", "comm_nhl", secrets.token_urlsafe(12), allowed="@example.com")
    ctx = kit.signed_in("pat@example.com")
    out = run_middleware(ctx, "s4hc_health", {}, lambda c, fn=tool("s4hc_health"): fn(ctx=c))
    assert out["tenants"] == ["acme", "nhl"] and out["sign_in_needed"] == ["acme"]
    sign_in(servers)
    out = run_middleware(ctx, "s4hc_health", {}, lambda c, fn=tool("s4hc_health"): fn(ctx=c))
    assert "sign_in_needed" not in out
    out = run_middleware(ctx, "s4hc_health", {"tenant": "acme"}, lambda c, fn=tool("s4hc_health"): fn(ctx=c))
    assert out["auth_mode"] == "person-sign-in"
    assert out["read_as"]["your_sap_sign_in"] == sorted(acme().person_services)


def test_a_local_mcp_reads_the_client_with_its_communication_user(servers, monkeypatch):
    monkeypatch.delenv("S4HC_SIGNIN_INSTANCE")
    connector._signin.cache_clear()
    t, p = tenants.CURRENT.set(acme()), tenants.PERSON.set("")
    try:
        conn = dependencies.resolve_connection(None)
    finally:
        tenants.CURRENT.reset(t)
        tenants.PERSON.reset(p)
    assert conn.source == "tenant" and conn.user == "comm_acme" and conn.person_auth is None


def test_the_return_address_never_comes_from_a_request(servers, monkeypatch):
    monkeypatch.setenv("VCAP_APPLICATION", '{"application_uris": ["a.example.com", "b.example.com"]}')
    with pytest.raises(S4HCError, match="S4HC_PUBLIC_URL"):
        person_signin.needed("pat@example.com", acme())
    monkeypatch.setenv("S4HC_PUBLIC_URL", f"https://{kit.ROUTE}")
    link = person_signin.needed("pat@example.com", acme())["Sign In Link"]
    assert link.startswith(f"https://{kit.ROUTE}/signin/start/")
    monkeypatch.delenv("S4HC_PUBLIC_URL")
    r = gate().get(_path(link), headers={"x-forwarded-host": "evil.example.com"})
    assert r.status_code == 500 and not servers.posts

"""The Claude connector's sign-in (src/s4hc/connector.py): the binding, the sign-in metadata, every token
check, and the HTTP gate in front of /mcp. Generated keys, made-up hosts and people."""

from __future__ import annotations

import json
import logging
import secrets

import pytest
from starlette.testclient import TestClient

import connector_kit as kit
from src.s4hc import connector


@pytest.fixture(autouse=True)
def _connector(monkeypatch):
    kit.connector_env(monkeypatch)
    for var in ("S4HC_CONNECTOR_USERS", "S4HC_PUBLIC_URL"):
        monkeypatch.delenv(var, raising=False)
    fetched = []

    def fetch(base):
        fetched.append(base)
        return kit.jwks()

    monkeypatch.setattr(connector, "_fetch_jwks", fetch)
    connector._KEYS.clear()
    connector._signin.cache_clear()
    yield fetched
    connector._KEYS.clear()
    connector._signin.cache_clear()


# ------------------------------------------------------------ the binding

def test_signin_is_the_named_xsuaa_binding():
    own = connector.signin()
    assert own == {"url": kit.XSUAA_URL, "issuer": f"{kit.XSUAA_URL}/oauth/token", "xsappname": kit.XSAPPNAME,
                   "clientid": kit.CLIENT_ID, "scope": kit.SCOPE}
    assert connector.on()


def test_off_without_the_setting(monkeypatch):
    monkeypatch.delenv("S4HC_SIGNIN_INSTANCE")
    assert connector.signin() is None and not connector.on()


@pytest.mark.parametrize("services, message", [
    (kit.vcap_services(name="another-instance"), "not bound to this app"),
    ("", "not bound to this app"),
    ("{not json", "not bound to this app"),
    (kit.vcap_services(copies=2), "bound more than once"),
    (kit.vcap_services(url=""), "is it an XSUAA instance"),
    (kit.vcap_services(url="http://s4-test.authentication.example.com"), "is it an XSUAA instance"),
    (kit.vcap_services(clientid=""), "is it an XSUAA instance"),
])
def test_a_misbound_signin_refuses(monkeypatch, services, message):
    monkeypatch.setenv("VCAP_SERVICES", services)
    with pytest.raises(RuntimeError, match=message):
        connector.signin()
    assert connector.on()  # still the connector: nothing else may get in
    assert connector.verified_person(kit.token()) is None


# ------------------------------------------------------------ what Claude reads

def test_metadata_is_what_claude_needs():
    own = connector.signin()
    url = connector.public_mcp_url({})
    assert url == f"https://{kit.ROUTE}/mcp"
    assert connector.metadata(url, own) == {
        "resource": f"https://{kit.ROUTE}/mcp",
        "authorization_servers": [f"{kit.XSUAA_URL}/oauth/token"],
        "scopes_supported": [kit.SCOPE, "openid"],  # always the scope (CALM: no scope listed, every Connect failed)
        "bearer_methods_supported": ["header"],
        "resource_name": "SAP S/4HANA Cloud",
    }


def test_challenge_points_at_the_metadata():
    own = connector.signin()
    url = f"https://{kit.ROUTE}/mcp"
    meta = f'resource_metadata="https://{kit.ROUTE}/.well-known/oauth-protected-resource/mcp"'
    assert connector.challenge(url, own) == f'Bearer {meta}, scope="{kit.SCOPE} openid"'
    assert connector.challenge(url, own, "insufficient_scope") == \
        f'Bearer {meta}, scope="{kit.SCOPE} openid", error="insufficient_scope"'


def test_public_url(monkeypatch):
    monkeypatch.setenv("S4HC_PUBLIC_URL", "https://s4.example.com/")
    assert connector.public_mcp_url({"host": "evil.example.com"}) == "https://s4.example.com/mcp"
    monkeypatch.setenv("S4HC_PUBLIC_URL", "https://s4.example.com/mcp")
    assert connector.public_mcp_url({}) == "https://s4.example.com/mcp"
    monkeypatch.delenv("S4HC_PUBLIC_URL")
    assert connector.public_mcp_url({"host": "evil.example.com"}) == f"https://{kit.ROUTE}/mcp"
    monkeypatch.setenv("VCAP_APPLICATION", json.dumps({"application_uris": ["a.example.com", "b.example.com"]}))
    assert connector.public_mcp_url({"host": "a.example.com"}) == "https://a.example.com/mcp"  # never guessed
    monkeypatch.setenv("VCAP_APPLICATION", "")
    assert connector.public_mcp_url({"host": "127.0.0.1:8000"}) == "http://127.0.0.1:8000/mcp"


# ------------------------------------------------------------ the token

def test_a_valid_signin_is_a_person():
    claims = connector.verified_person(kit.token("Pat@Example.com"))
    assert claims is not None and connector.person_email(claims) == "pat@example.com"


def test_without_the_role_signed_in_but_not_let_in():
    tok = kit.token(scope=("openid",))
    assert connector.verified_person(tok) is None
    assert connector.verified_person(tok, require_role=False) is not None


@pytest.mark.parametrize("why, kwargs", [
    ("expired", {"exp_in": -120}),
    ("forged", {"key": kit.OTHER_KEY}),
    ("another sign-in service", {"iss": "https://other.authentication.example.com/oauth/token"}),
    ("another client", {"aud": ("other-app",), "cid": "sb-other-app"}),
    ("a technical client", {"grant_type": "client_credentials"}),
    ("no grant type", {"grant_type": None}),
    ("no person", {"user_name": None}),
    ("an unknown key", {"kid": "key-9"}),
])
def test_refused_tokens(why, kwargs, caplog):
    caplog.set_level(logging.WARNING, logger="s4hc-mcp.connector")
    tok = kit.token("pat@example.com", **kwargs)
    assert connector.verified_person(tok) is None, why
    assert connector.verified_person(tok, require_role=False) is None, why
    assert "Connector sign-in refused" in caplog.text
    assert "pat@example.com" not in caplog.text and tok not in caplog.text  # why, never who or the token


@pytest.mark.parametrize("tok", ["", "not-a-jwt", secrets.token_urlsafe(32), "a.b.c"])
def test_not_a_jwt(tok):
    assert connector.verified_person(tok) is None
    assert connector.verified_person(tok, require_role=False) is None


def test_for_the_connector_by_its_client_when_aud_names_neither():
    # XSUAA derives aud from scopes: someone without the role gets a token whose aud names neither.
    assert connector.verified_person(kit.token(aud=("openid",)), require_role=False) is not None
    assert connector.verified_person(kit.token(aud=("openid",), cid="sb-other")) is None


def test_connector_users_need_the_company_login(monkeypatch):
    monkeypatch.setenv("S4HC_CONNECTOR_USERS", "@example.com, lee@example.org")
    assert connector.verified_person(kit.token("pat@example.com", scope=("openid",)))
    assert connector.verified_person(kit.token("lee@example.org", scope=("openid",)))
    assert connector.verified_person(kit.token("sam@example.org", scope=("openid",))) is None
    assert connector.verified_person(kit.token("pat@notexample.com", scope=("openid",))) is None
    # SAP's public login, where anyone can register, never stands in for the role.
    assert connector.verified_person(kit.token("pat@example.com", scope=("openid",), origin="sap.default")) is None
    assert connector.verified_person(kit.token("pat@example.com", origin="sap.default"))  # with the role: fine


def test_keys_are_cached_and_refetched_at_most_once_a_minute(_connector, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(connector.time, "monotonic", lambda: clock[0])
    assert connector.verified_person(kit.token()) and connector.verified_person(kit.token())
    assert len(_connector) == 1
    assert connector.verified_person(kit.token(kid="key-9")) is None
    assert connector.verified_person(kit.token(kid="key-9")) is None
    assert len(_connector) == 1  # an unknown key id doesn't hammer the sign-in service
    clock[0] += 61
    assert connector.verified_person(kit.token(kid="key-9")) is None
    assert len(_connector) == 2
    clock[0] += connector.KEYS_TTL + 1
    assert connector.verified_person(kit.token())
    assert len(_connector) == 3


def test_unreadable_keys_let_nobody_in(monkeypatch):
    def down(base):
        raise ConnectionError("down")
    monkeypatch.setattr(connector, "_fetch_jwks", down)
    assert connector.verified_person(kit.token()) is None


# ------------------------------------------------------------ the gate in front of /mcp

def _app():
    async def downstream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"through"})
    return TestClient(connector.ConnectorAuthMiddleware(downstream), base_url="https://evil.example.com")


def test_gate_serves_the_metadata():
    for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        resp = _app().get(path)
        assert resp.status_code == 200 and resp.headers["cache-control"] == "no-store"
        assert resp.json()["resource"] == f"https://{kit.ROUTE}/mcp"  # the route, not the Host header


def test_gate_without_a_signin_is_401_with_where_to_sign_in():
    resp = _app().post("/mcp", json={})
    assert resp.status_code == 401 and resp.json()["error"] == "invalid_token"
    assert resp.headers["www-authenticate"] == connector.challenge(f"https://{kit.ROUTE}/mcp", connector.signin())


@pytest.mark.parametrize("headers", [
    {"Authorization": "Bearer " + kit.token(key=kit.OTHER_KEY)},
    {"Authorization": "Bearer " + secrets.token_urlsafe(24)},  # an API key opens nothing here
    {"Authorization": "Basic " + secrets.token_urlsafe(16)},
    {"x-s4hc-base-url": "https://tenant-api.s4hana.cloud.sap", "x-s4hc-user": "u",
     "x-s4hc-password": secrets.token_urlsafe(12)},
])
def test_gate_refuses_everything_else(headers):
    resp = _app().post("/mcp", json={}, headers=headers)
    assert resp.status_code == 401 and resp.text != "through"


def test_gate_signed_in_without_the_role_is_403():
    resp = _app().post("/mcp", json={}, headers={"Authorization": "Bearer " + kit.token(scope=("openid",))})
    assert resp.status_code == 403 and resp.json()["error"] == "insufficient_scope"
    assert "S4 MCP Claude" in resp.json()["error_description"]
    assert 'error="insufficient_scope"' in resp.headers["www-authenticate"]


def test_gate_lets_a_valid_signin_through():
    for path in ("/mcp", "/mcp/"):
        resp = _app().post(path, json={}, headers={"Authorization": "Bearer " + kit.token()})
        assert resp.status_code == 200 and resp.text == "through"


def test_gate_leaves_other_paths_and_preflight_alone():
    assert _app().options("/mcp").text == "through"
    assert _app().get("/health").text == "through"

"""A private cloud (RISE) or on-premise client on the connector, reached through a BTP destination
(S4HC_TENANT_<NAME>_DESTINATION / _USER_DESTINATION) instead of a public cloud host and password."""

from __future__ import annotations

import contextlib
import secrets
import time

import pytest

import connector_kit as kit
from src.s4hc import access_files, connector, dependencies, graph, sap_auth, tenants
from src.s4hc.errors import S4HCError

PW = secrets.token_urlsafe(16)


class FakeDestinations:
    """Stands in for the BTP Destination service: records each lookup, answers per token."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    def resolve(self, name: str, user_jwt: str | None = None) -> sap_auth.SapTarget:
        self.calls.append((name, user_jwt))
        who = "shared" if user_jwt is None else f"person-{user_jwt[-6:]}"
        return sap_auth.SapTarget(base_url="http://s4.client.internal:443", headers={"Authorization": f"Bearer {who}"},
                                  expires_at=time.time() + 600, proxy_url="http://connectivity-proxy:20003",
                                  sap_client="100")


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    kit.connector_env(monkeypatch)
    for var in ("S4HC_CONNECTOR_USERS", "S4HC_ACCESS_FILE", "S4HC_ACCESS_SITE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(connector, "_fetch_jwks", lambda base: kit.jwks())
    connector._KEYS.clear()
    connector._signin.cache_clear()
    access_files.reset()
    graph.reset()
    monkeypatch.setenv("S4HC_TENANT_ACME_DESTINATION", "ACME_S4_TECH")
    monkeypatch.setenv("S4HC_TENANT_ACME_ALLOWED_USERS", "@example.com")
    monkeypatch.setenv("S4HC_TENANT_RISE_USER_DESTINATION", "RISE_S4_PP")
    monkeypatch.setenv("S4HC_TENANT_RISE_ALLOWED_USERS", "@example.com")
    kit.tenant_env(monkeypatch, "lutron", "comm_lutron", PW, allowed="@example.com")
    fake = FakeDestinations()
    monkeypatch.setattr(sap_auth, "destination_service", lambda: fake)
    yield fake
    connector._signin.cache_clear()


@contextlib.contextmanager
def in_call(tenant, person="", token=""):
    t, p, k = tenants.CURRENT.set(tenant), tenants.PERSON.set(person), tenants.PERSON_TOKEN.set(token)
    try:
        yield
    finally:
        tenants.CURRENT.reset(t)
        tenants.PERSON.reset(p)
        tenants.PERSON_TOKEN.reset(k)


def _bearer(ctx) -> str:
    return connector.bearer(ctx.request_context.request.headers)


# ------------------------------------------------------------ configuration

def test_destination_clients_are_discovered_with_their_own_names():
    everyone = tenants.configured()
    assert {"acme", "rise", "lutron"} <= set(everyone)
    acme, rise = everyone["acme"], everyone["rise"]
    assert (acme.destination, acme.user_destination, acme.base_url, acme.user, acme.password, acme.missing) == \
        ("ACME_S4_TECH", "", "", "", "", ())
    assert (rise.user_destination, rise.destination, rise.missing) == ("RISE_S4_PP", "", ())
    assert rise.per_person and not acme.per_person
    assert "rise_user" not in everyone  # _USER_DESTINATION names the client "rise", not "rise_user"
    assert everyone["lutron"].missing == ()  # public cloud clients are unchanged


@pytest.mark.parametrize("var,value,missing", [
    ("S4HC_TENANT_ACME_BASE_URL", "https://acme-api.s4hana.cloud.sap", "set exactly one"),
    ("S4HC_TENANT_ACME_USER_DESTINATION", "ACME_PP", "set exactly one"),
    ("S4HC_TENANT_ACME_PASSWORD", "x", "the BTP destination holds the credential"),
    ("S4HC_TENANT_ACME_USER", "x", "the BTP destination holds the credential"),
    ("S4HC_TENANT_ACME_SIGNIN_CLIENT_ID", "X", "the BTP destination holds the credential"),
    ("S4HC_TENANT_ACME_DESTINATION", "bad name;", "letters, digits"),
])
def test_a_mixed_or_bad_setup_says_what_to_fix(monkeypatch, var, value, missing):
    monkeypatch.setenv(var, value)
    acme = tenants.configured()["acme"]
    assert any(missing in m for m in acme.missing), acme.missing
    with pytest.raises(S4HCError, match="NOT_CONFIGURED"):
        tenants._ready(acme)


# ------------------------------------------------------------ one shared SAP user

def test_a_shared_destination_reaches_sap_through_it(_env):
    acme = tenants.configured()["acme"]
    with in_call(acme, "pat@example.com", kit.token()):
        conn = dependencies.resolve_connection(kit.signed_in())
        assert _env.calls == []  # resolving stays network-free
        client = dependencies.build_client(conn)
        info = dependencies.connection_info(kit.signed_in())
    assert (conn.source, conn.tenant, conn.user, conn.password) == ("tenant_destination", "acme", None, None)
    assert _env.calls[0] == ("ACME_S4_TECH", None)  # no person's token goes to a technical destination
    assert client.base_url == "http://s4.client.internal:443"
    assert info["auth_mode"] == "btp-destination" and "ACME_S4_TECH" in info["base_url"]
    assert info["read_as"] == {"shared_user": "every service, through BTP destination ACME_S4_TECH"}


def test_everyone_shares_the_client_but_not_the_rate_limit():
    acme = tenants.configured()["acme"]
    keys = set()
    for who in ("pat@example.com", "lee@example.com"):
        with in_call(acme, who, kit.token(who)):
            key, trusted = dependencies.rate_limit_key(kit.signed_in(who))
            assert trusted
            keys.add(key)
    assert len(keys) == 2


# ------------------------------------------------------------ each person as themselves

def test_each_person_reaches_sap_as_themselves(_env):
    rise = tenants.configured()["rise"]
    prints = {}
    for who in ("pat@example.com", "lee@example.com"):
        tok = kit.token(who)
        with in_call(rise, who, tok):
            conn = dependencies.resolve_connection(kit.signed_in(who))
            assert conn.per_call  # bound to this person's token: never a cached client
            dependencies.build_client(conn)
        prints[who] = conn.fingerprint
        assert _env.calls[-1] == ("RISE_S4_PP", tok)  # their own token, nobody else's
    assert prints["pat@example.com"] != prints["lee@example.com"]
    with in_call(rise, "pat@example.com", kit.token()):
        info = dependencies.connection_info(kit.signed_in())
    assert info["auth_mode"] == "principal-propagation" and info["read_as"]["shared_user"] == "none"


@pytest.mark.parametrize("person,token", [("", ""), ("pat@example.com", ""), ("", "tok")])
def test_no_person_no_call_and_never_a_shared_user(_env, person, token):
    rise = tenants.configured()["rise"]
    with in_call(rise, person, token), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        dependencies.resolve_connection(kit.signed_in())
    assert _env.calls == []


def test_off_the_connector_a_per_person_client_opens_for_nobody(monkeypatch, _env):
    monkeypatch.delenv("S4HC_SIGNIN_INSTANCE")
    rise = tenants.configured()["rise"]
    with in_call(rise, "pat@example.com", "tok"), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        dependencies.resolve_connection(None)
    assert _env.calls == []


def test_the_person_token_is_only_a_verified_one():
    ctx = kit.signed_in()
    assert tenants.caller_token(ctx) == _bearer(ctx)
    assert tenants.caller_token(kit.Ctx({"Authorization": "Bearer not-a-token"})) == ""
    assert tenants.caller_token(kit.Ctx({"Authorization": f"Bearer {kit.token(exp_in=-60)}"})) == ""
    assert tenants.caller_token(None) == ""


def test_the_middleware_hands_over_the_token_and_takes_it_back():
    from test_tenants import run_middleware

    seen_token = {}

    def tool(ctx):
        seen_token["token"] = tenants.PERSON_TOKEN.get()
        return "ok"

    ctx = kit.signed_in("pat@example.com")
    _, seen = run_middleware(ctx, "cost_center_summary", {"tenant": "rise"}, tool)
    assert seen["tenant"].name == "rise"
    assert seen_token["token"] == _bearer(ctx)
    assert tenants.PERSON_TOKEN.get() == ""  # reset after the call

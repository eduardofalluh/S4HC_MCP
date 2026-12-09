"""Each person's own SAP user over a shared destination's route (src/s4hc/personal_login.py): the link, the
connector's same-person check, the form, the test logon, every request as the person and never as the
destination's technical user, writes, 401, tries, and what is never shown or logged. Fakes for XSUAA, the BTP
destination and SAP; made-up hosts and people; secrets generated per run."""

from __future__ import annotations

import base64
import contextlib
import html
import json
import logging
import re
import secrets
import time
from urllib.parse import urlsplit

import pytest
import requests
from requests.structures import CaseInsensitiveDict

import connector_kit as kit
from src.s4hc import access_files, connector, dependencies, graph, person_signin, personal_login, sap_auth, tenants
from src.s4hc.errors import S4HCError
from src.s4hc.tools import abap, abap_write
from test_person_signin import SECRET, Servers, gate, open_link, run_middleware

TECH_PW = secrets.token_urlsafe(16)  # the destination's technical user: must never be sent
PAT_USER, PAT_PW = "PATDEV", "pw-" + secrets.token_urlsafe(12)
ORIGIN = f"https://{kit.ROUTE}"


def _basic(user, pw):
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


class FakeSAP:
    """TDD behind the Cloud Connector: knows one person, records every request as sent."""

    def __init__(self) -> None:
        self.sent: list[requests.PreparedRequest] = []
        self.refuse = False
        self.locked = False

    def send(self, session, prepared, **kw):
        self.sent.append(prepared)
        u = urlsplit(prepared.url)
        h = prepared.headers
        assert TECH_PW not in json.dumps(dict(h)) and "ZCODEGENIE" not in json.dumps(dict(h))
        assert h.get("Proxy-Authorization") == "Bearer proxy-token" and h.get("sap-client") == "100"
        if self.refuse or h.get("Authorization") != _basic(PAT_USER, PAT_PW):
            return self._resp(prepared, 401, "")
        if u.path.endswith("/discovery"):
            return self._resp(prepared, 200, "<app:service/>", {"x-csrf-token": "tok"})
        if "_action=LOCK" in (u.query or ""):
            self.locked = True
            return self._resp(prepared, 200, "<DATA><LOCK_HANDLE>H1</LOCK_HANDLE><CORRNR></CORRNR></DATA>")
        if "_action=UNLOCK" in (u.query or ""):
            self.locked = False
            return self._resp(prepared, 200, "")
        if prepared.method == "PUT":
            assert self.locked
            return self._resp(prepared, 200, "")
        if u.path.endswith("/activation"):
            return self._resp(prepared, 200, "")
        if u.path.endswith("/source/main"):
            return self._resp(prepared, 200, "CLASS zcl_x DEFINITION PUBLIC.\nENDCLASS.")
        return self._resp(prepared, 404, "")

    @staticmethod
    def _resp(prepared, status, text, headers=None):
        r = requests.Response()
        r.status_code, r._content, r.url, r.request = status, text.encode(), prepared.url, prepared
        r.headers, r._content_consumed = CaseInsensitiveDict(headers or {}), True
        return r


class FakeDestinations:
    def resolve(self, name, user_jwt=None):
        assert name == "SAP_BACKEND" and user_jwt is None
        return sap_auth.SapTarget(base_url="http://sandbox-tdd-1:44301", headers={"Proxy-Authorization":
                                  "Bearer proxy-token"}, expires_at=time.time() + 600,
                                  proxy_url="http://connectivity-proxy:20003", basic=("ZCODEGENIE", TECH_PW),
                                  sap_client="100", authentication="BasicAuthentication")


@pytest.fixture
def sap(monkeypatch):
    kit.connector_env(monkeypatch, VCAP_SERVICES=kit.vcap_services(clientsecret=SECRET), S4HC_ABAP_WRITES="true")
    for var in ("S4HC_CONNECTOR_USERS", "S4HC_ACCESS_FILE", "S4HC_PUBLIC_URL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(connector, "_fetch_jwks", lambda base: kit.jwks())
    connector._KEYS.clear()
    connector._signin.cache_clear()
    access_files.reset()
    graph.reset()
    for store in (person_signin._USED, personal_login._LOGINS, personal_login._TRIES):
        store.clear()
    for k, v in {"DESTINATION": "SAP_BACKEND", "PERSONAL_LOGIN": "true", "ALLOWED_USERS": "@example.com",
                 "ABAP_WRITES": "true"}.items():
        monkeypatch.setenv(f"S4HC_TENANT_TDD_{k}", v)
    xsuaa, fake = Servers(), FakeSAP()
    monkeypatch.setattr(person_signin.requests, "post", xsuaa.post)
    monkeypatch.setattr(requests.Session, "send", lambda self, prepared, **kw: fake.send(self, prepared, **kw))
    # conftest routes Session.get to the OData fake; here every request goes through send, after auth is applied
    monkeypatch.setattr(requests.Session, "get", lambda self, url, **kw: requests.Session.request(self, "GET", url, **kw))
    monkeypatch.setattr(sap_auth, "destination_service", lambda: FakeDestinations())
    dependencies._cached.clear()
    yield xsuaa, fake
    connector._signin.cache_clear()


def tdd() -> tenants.Tenant:
    return tenants.configured()["tdd"]


@contextlib.contextmanager
def as_person(email="pat@example.com"):
    a, b = tenants.CURRENT.set(tdd()), tenants.PERSON.set(email)
    try:
        yield
    finally:
        tenants.CURRENT.reset(a)
        tenants.PERSON.reset(b)


def _state(page: str) -> str:
    return html.unescape(re.search(r"name='state' value='([^']+)'", page).group(1))


def the_form(xsuaa, email="pat@example.com", opened_by=None):
    client = gate()
    link = person_signin.needed(email, tdd())["Sign In Link"]
    page, _ = open_link(client, xsuaa, link, opened_by or email)
    return client, page


def post(client, state, user=PAT_USER, pw=PAT_PW, origin=ORIGIN, fetch_site=None):
    headers = {"Origin": origin, **({"Sec-Fetch-Site": fetch_site} if fetch_site else {})}
    return client.post("/signin/password", data={"state": state, "user": user, "password": pw}, headers=headers)


def sign_in(xsuaa):
    client, page = the_form(xsuaa)
    assert page.status_code == 200 and "Your SAP login for tdd" in page.text
    done = post(client, _state(page.text))
    assert done.status_code == 200 and f"as {PAT_USER}" in done.text, done.text
    return client


def test_without_a_login_a_call_answers_with_the_link(sap):
    out = run_middleware(kit.signed_in("pat@example.com"), "abap_get_source", {"tenant": "tdd", "name": "ZCL_X"})
    answer = out.structured_content
    assert answer["status"] == "sign_in_needed" and "/signin/start/" in answer["Sign In Link"]
    assert "never ask for their SAP password" in answer["message"]
    assert sap[1].sent == []


def test_reads_and_writes_go_as_the_person_never_the_technical_user(sap, caplog):
    xsuaa, fake = sap
    caplog.set_level(logging.DEBUG)
    sign_in(xsuaa)
    with as_person():
        assert "ENDCLASS" in abap.get_source(kit.signed_in(), "CLAS", "ZCL_X")["source"]
        out = abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.")
    assert out["saved"] and out["unlocked"]
    assert len(fake.sent) >= 6 and all(r.headers["Authorization"] == _basic(PAT_USER, PAT_PW) for r in fake.sent)
    assert PAT_PW not in caplog.text and TECH_PW not in caplog.text


def test_a_forwarded_link_shows_no_form(sap):
    client, page = the_form(sap[0], opened_by="lee@example.com")
    assert page.status_code == 403 and "made for someone else" in page.text and "password" not in page.text.lower()


def test_a_wrong_password_keeps_nothing_and_the_state_works_once(sap):
    xsuaa, fake = sap
    client, page = the_form(xsuaa)
    state = _state(page.text)
    wrong = post(client, state, pw="nope")
    assert wrong.status_code == 200 and "refused that user or password" in wrong.text and "nope" not in wrong.text
    assert not personal_login.has_login("pat@example.com", tdd())
    assert post(client, state).status_code == 400  # used
    right = post(client, _state(wrong.text))  # the fresh form
    assert right.status_code == 200 and personal_login.has_login("pat@example.com", tdd())


def test_a_browser_that_sends_origin_null_from_the_same_page_gets_in(sap):
    client, page = the_form(sap[0])
    assert post(client, _state(page.text), origin="null", fetch_site="same-origin").status_code == 200
    assert personal_login.has_login("pat@example.com", tdd())


@pytest.mark.parametrize("origin,fetch_site", [("https://evil.example.com", None), ("", None), ("null", None),
                                               ("null", "cross-site"), ("https://evil.example.com", "same-origin")])
def test_a_post_from_elsewhere_is_refused(sap, origin, fetch_site):
    client, page = the_form(sap[0])
    assert post(client, _state(page.text), origin=origin, fetch_site=fetch_site).status_code == 403
    assert not personal_login.has_login("pat@example.com", tdd()) and sap[1].sent == []


def test_a_tampered_state_is_refused(sap):
    client, page = the_form(sap[0])
    assert post(client, _state(page.text)[:-4] + "AAAA").status_code == 400


def test_tries_are_limited(sap):
    client, page = the_form(sap[0])
    for _ in range(personal_login.TRIES):
        page = post(client, _state(page.text), pw="nope")
        assert page.status_code == 200
    assert post(client, _state(page.text)).status_code == 429
    assert len(sap[1].sent) == personal_login.TRIES


def test_a_refused_login_is_forgotten_and_asked_for_again(sap):
    xsuaa, fake = sap
    sign_in(xsuaa)
    fake.refuse = True
    with as_person(), pytest.raises(S4HCError, match="SAP_UNAUTHORIZED"):
        abap.get_source(kit.signed_in(), "CLAS", "ZCL_X")
    assert not personal_login.has_login("pat@example.com", tdd())
    out = run_middleware(kit.signed_in("pat@example.com"), "abap_get_source", {"tenant": "tdd", "name": "ZCL_X"})
    assert out.structured_content["status"] == "sign_in_needed"


def test_an_unused_login_ends(sap, monkeypatch):
    sign_in(sap[0])
    later = time.time() + personal_login.IDLE + 1
    monkeypatch.setattr(personal_login, "_now", lambda: later)
    assert not personal_login.has_login("pat@example.com", tdd())


def test_another_person_never_gets_my_login(sap):
    sign_in(sap[0])
    assert not personal_login.has_login("lee@example.com", tdd())
    with as_person("lee@example.com"), pytest.raises(S4HCError, match="SAP_UNAUTHORIZED"):
        abap.get_source(kit.signed_in("lee@example.com"), "CLAS", "ZCL_X")


def test_personal_login_needs_a_destination(sap, monkeypatch):
    monkeypatch.delenv("S4HC_TENANT_TDD_DESTINATION")
    kit.tenant_env(monkeypatch, "tdd", "x", "y")
    assert any("PERSONAL_LOGIN needs" in m for m in tdd().missing)

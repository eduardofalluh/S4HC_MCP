"""ABAP create tools (src/s4hc/tools/abap_create.py) against a fake ADT with CSRF and locks: creating objects with
and without source, editing part of a source, transports, the write gates, and bad input. Made-up hosts/people."""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import time
from urllib.parse import urlparse

import pytest
import requests
from fastmcp import FastMCP

import connector_kit as kit
from fake_s4hc import FakeResp
from src.s4hc import access_files, connector, dependencies, graph, sap_auth, tenants
from src.s4hc.errors import S4HCError
from src.s4hc.tools import abap_create as ac

TOKEN = "csrf-" + secrets.token_hex(4)
SOURCE = "REPORT zprog.\nDATA lv_a TYPE i.\nlv_a = 1.\nlv_a = 1.\n"


class FakeADT:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.source = SOURCE
        self.locked = False
        self.release_xml = '<tm:releasereports><chkrun:checkMessage chkrun:type="I" chkrun:shortText="Released"/>' \
                           '</tm:releasereports>'

    def request(self, method, url, params=None, data=None, headers=None, **kw):
        path = urlparse(url).path.replace("/sap/bc/adt", "")
        h, p = dict(headers or {}), dict(params or {})
        self.calls.append({"method": method, "path": path, "params": p, "data": data, "headers": h})
        if method != "GET" and h.get("x-csrf-token") != TOKEN:
            return FakeResp(403, text="CSRF", headers={"x-csrf-token": "Required"})
        if path == "/discovery":
            return FakeResp(200, text="<app:service/>", headers={"x-csrf-token": TOKEN})
        if method == "GET" and path.endswith("/source/main"):
            return FakeResp(200, text=self.source)
        if p.get("_action") == "LOCK":
            self.locked = True
            return FakeResp(200, text="<DATA><LOCK_HANDLE>H1</LOCK_HANDLE><CORRNR></CORRNR></DATA>")
        if p.get("_action") == "UNLOCK":
            self.locked = False
            return FakeResp(200, text="")
        if method == "PUT":
            assert self.locked
            self.source = data.decode()
            return FakeResp(200, text="")
        if path == "/activation" or (method == "POST" and path in ("/programs/programs", "/oo/classes",
                                                                   "/functions/groups/zfg/fmodules")):
            return FakeResp(200, text="")
        if path == "/cts/transports":
            return FakeResp(200, text="/com.sap.cts/object_record/S4HK900042")
        if path == "/cts/transportrequests/S4HK900042/newreleasejobs":
            return FakeResp(200, text=self.release_xml)
        return FakeResp(404, text="")


class FakeDestinations:
    def resolve(self, name, user_jwt=None):
        return sap_auth.SapTarget(base_url="http://s4dev.client.internal:443", headers={"Authorization": "Bearer x"},
                                  expires_at=time.time() + 600, proxy_url="http://connectivity-proxy:20003")


@pytest.fixture(autouse=True)
def adt(monkeypatch):
    kit.connector_env(monkeypatch, S4HC_ABAP_WRITES="true")
    monkeypatch.setattr(connector, "_fetch_jwks", lambda base: kit.jwks())
    connector._KEYS.clear()
    connector._signin.cache_clear()
    access_files.reset()
    graph.reset()
    for name, var, value in (("DEV", "USER_DESTINATION", "DEV_PP"), ("QAS", "USER_DESTINATION", "QAS_PP")):
        monkeypatch.setenv(f"S4HC_TENANT_{name}_{var}", value)
        monkeypatch.setenv(f"S4HC_TENANT_{name}_ALLOWED_USERS", "@example.com")
    monkeypatch.setenv("S4HC_TENANT_DEV_ABAP_WRITES", "true")
    fake = FakeADT()
    monkeypatch.setattr(requests.Session, "request", lambda self, method, url, **kw: fake.request(method, url, **kw))
    monkeypatch.setattr(requests.Session, "get", lambda self, url, **kw: fake.request("GET", url, **kw))
    monkeypatch.setattr(sap_auth, "destination_service", lambda: FakeDestinations())
    dependencies._cached.clear()
    yield fake
    connector._signin.cache_clear()


@contextlib.contextmanager
def as_person(name="dev", email="pat@example.com"):
    t = tenants.configured()[name]
    a, b, c = tenants.CURRENT.set(t), tenants.PERSON.set(email), tenants.PERSON_TOKEN.set(kit.token(email))
    try:
        yield
    finally:
        tenants.CURRENT.reset(a)
        tenants.PERSON.reset(b)
        tenants.PERSON_TOKEN.reset(c)


def test_create_a_program_with_its_first_source(adt):
    with as_person():
        out = ac.create_object(kit.signed_in(), "PROG", "zprog", "$tmp", 'Sales "report" & more',
                               source="REPORT zprog.")
    post = next(c for c in adt.calls if c["path"] == "/programs/programs")
    body = post["data"].decode()
    assert 'adtcore:name="ZPROG"' in body and 'adtcore:type="PROG/P"' in body
    assert '<adtcore:packageRef adtcore:name="$TMP"/>' in body and "&quot;report&quot; &amp; more" in body
    assert post["params"] == {}
    assert out["created"] and out["source"]["saved"] and adt.source == "REPORT zprog."


def test_create_a_function_module_in_its_group(adt):
    with as_person():
        ac.create_object(kit.signed_in(), "FUNC", "Z_FM", "ZSALES", "A module", transport="s4hk900001",
                         function_group="ZFG")
    post = next(c for c in adt.calls if c["path"] == "/functions/groups/zfg/fmodules")
    assert post["params"] == {"corrNr": "S4HK900001"}
    assert 'adtcore:containerRef adtcore:name="ZFG" adtcore:type="FUGR/F"' in post["data"].decode()


def test_edit_replaces_one_exact_match(adt):
    with as_person():
        out = ac.edit_source(kit.signed_in(), "PROG", "ZPROG", "DATA lv_a TYPE i.", "DATA lv_a TYPE string.")
    assert out["saved"] and out["replaced"] == 1 and "TYPE string" in adt.source


def test_edit_refuses_an_ambiguous_match(adt):
    with as_person(), pytest.raises(S4HCError, match="2 times") as exc:
        ac.edit_source(kit.signed_in(), "PROG", "ZPROG", "lv_a = 1.", "lv_a = 2.")
    assert "lines 3, 4" in str(exc.value) and adt.source == SOURCE and not any(c["method"] == "PUT" for c in adt.calls)
    with as_person():
        out = ac.edit_source(kit.signed_in(), "PROG", "ZPROG", "lv_a = 1.", "lv_a = 2.", replace_all=True)
    assert out["replaced"] == 2 and adt.source.count("lv_a = 2.") == 2


def test_edit_of_missing_text_changes_nothing(adt):
    with as_person(), pytest.raises(S4HCError, match="not in ZPROG"):
        ac.edit_source(kit.signed_in(), "PROG", "ZPROG", "nope", "x")
    assert not any(c["method"] in ("PUT", "POST") and c["path"] != "/discovery" for c in adt.calls)


def test_create_and_release_a_transport(adt):
    with as_person():
        out = ac.create_transport(kit.signed_in(), "zsales", "Sales <fix>")
        assert out["transport"] == "S4HK900042"
        body = next(c for c in adt.calls if c["path"] == "/cts/transports")["data"].decode()
        assert "<DEVCLASS>ZSALES</DEVCLASS>" in body and "Sales &lt;fix&gt;" in body
        rel = ac.release_transport(kit.signed_in(), "S4HK900042")
    assert rel["released"] and rel["messages"] == [{"type": "I", "text": "Released"}]


def test_a_failed_release_says_so(adt):
    adt.release_xml = '<x><chkrun:checkMessage chkrun:type="E" chkrun:shortText="Objects locked"/></x>'
    with as_person():
        rel = ac.release_transport(kit.signed_in(), "S4HK900042")
    assert not rel["released"] and rel["messages"][0]["text"] == "Objects locked"


@pytest.mark.parametrize("call", [
    lambda c: ac.create_object(c, "XYZ", "ZPROG", "$TMP", "d"),
    lambda c: ac.create_object(c, "PROG", "ZPROG", "a b", "d"),
    lambda c: ac.create_object(c, "PROG", "ZPROG", "$TMP", ""),
    lambda c: ac.create_object(c, "PROG", "ZPROG", "$TMP", "x" * 61),
    lambda c: ac.create_object(c, "PROG", "../x", "$TMP", "d"),
    lambda c: ac.create_object(c, "MSAG", "ZMSG", "$TMP", "d", source="x"),
    lambda c: ac.create_object(c, "FUNC", "Z_FM", "$TMP", "d"),
    lambda c: ac.create_object(c, "PROG", "ZPROG", "$TMP", "d", transport="S4HK90; DROP"),
    lambda c: ac.create_transport(c, "$TMP", "d"),
    lambda c: ac.release_transport(c, ""),
    lambda c: ac.edit_source(c, "PROG", "ZPROG", "", "x"),
])
def test_bad_input_never_reaches_sap(adt, call):
    with as_person(), pytest.raises(S4HCError, match="INVALID_SCOPE"):
        call(kit.signed_in())
    assert adt.calls == []


def test_only_dev_clients_with_writes_on(adt, monkeypatch):
    with as_person("qas"), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        ac.create_object(kit.signed_in(), "PROG", "ZPROG", "$TMP", "d")
    monkeypatch.delenv("S4HC_ABAP_WRITES")
    with as_person(), pytest.raises(S4HCError, match="DISABLED"):
        ac.release_transport(kit.signed_in(), "S4HK900042")
    assert adt.calls == []


def test_registered_with_release_marked_destructive():
    mcp = FastMCP("t")
    ac.register(mcp)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert set(tools) == {"abap_create_object", "abap_edit_source", "abap_create_transport", "abap_release_transport"}
    assert tools["abap_release_transport"].annotations.destructive_hint is True

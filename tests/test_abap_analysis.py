"""ABAP analysis tools (src/s4hc/tools/abap_analysis.py) against a fake ADT: each tool's request, the parsing of
SAP's answer, the read gate, and bad input that never reaches SAP. Made-up hosts and people."""

from __future__ import annotations

import asyncio
import base64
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
from src.s4hc.tools import abap_analysis as aa

TOKEN = "csrf-" + secrets.token_hex(4)

ANSWERS = {
    ("POST", "/repository/informationsystem/usageReferences"): """<usageReferences:usageReferenceResult
 xmlns:usageReferences="http://www.sap.com/adt/ris/usageReferences" xmlns:adtcore="http://www.sap.com/adt/core">
<usageReferences:referencedObjects>
<usageReferences:referencedObject uri="/sap/bc/adt/packages/zsales" parentUri="" isResult="false">
<usageReferences:adtObject adtcore:name="ZSALES" adtcore:type="DEVC/K"/></usageReferences:referencedObject>
<usageReferences:referencedObject uri="/sap/bc/adt/programs/programs/zuse" isResult="true">
<usageReferences:adtObject adtcore:name="ZUSE" adtcore:type="PROG/P" adtcore:description="Uses &amp; calls">
<adtcore:packageRef adtcore:name="ZSALES"/></usageReferences:adtObject></usageReferences:referencedObject>
</usageReferences:referencedObjects></usageReferences:usageReferenceResult>""",
    ("POST", "/checkruns"): """<chkrun:checkRunReports xmlns:chkrun="http://www.sap.com/adt/checkrun"><chkrun:checkReport>
<chkrun:checkMessageList>
<chkrun:checkMessage chkrun:uri="/sap/bc/adt/programs/programs/zprog/source/main#start=3,7" chkrun:type="E"
 chkrun:shortText="Field &quot;LV_X&quot; is unknown."/>
<chkrun:checkMessage chkrun:uri="/sap/bc/adt/programs/programs/zprog/source/main#start=9,1" chkrun:type="W"
 chkrun:shortText="Unused."/>
</chkrun:checkMessageList></chkrun:checkReport></chkrun:checkRunReports>""",
    ("POST", "/atc/worklists"): "WL0001",
    ("POST", "/atc/runs"): "<atcworklist:worklistRun/>",
    ("GET", "/atc/worklists/WL0001"): """<atcworklist:worklist xmlns:atcfinding="http://www.sap.com/adt/atc/finding">
<objects><object><findings>
<atcfinding:finding adtcore:uri="/x" atcfinding:location="/sap/bc/adt/programs/programs/zprog/source/main#start=12,0"
 atcfinding:priority="1" atcfinding:checkTitle="Performance" atcfinding:messageTitle="SELECT in loop"/>
</findings></object></objects></atcworklist:worklist>""",
    ("POST", "/abapunit/testruns"): """<aunit:runResult xmlns:aunit="http://www.sap.com/adt/aunit"><program>
<testClasses><testClass adtcore:name="LTCL_SALES"><testMethods>
<testMethod adtcore:name="OK_CASE" executionTime="0.01"/>
<testMethod adtcore:name="BAD_CASE" executionTime="0.02"><alerts><alert kind="failedAssertion" severity="critical">
<title>Expected 2, got 3</title><details><detail text="at line 14"/></details></alert></alerts></testMethod>
</testMethods></testClass></testClasses></program></aunit:runResult>""",
    ("GET", "/activation/inactiveobjects"): """<ioc:inactiveObjects xmlns:ioc="http://www.sap.com/abapxml/inactiveCtsObjects">
<ioc:entry><ioc:object><ioc:ref adtcore:uri="/sap/bc/adt/oo/classes/zcl_x" adtcore:type="CLAS/OC" adtcore:name="ZCL_X"/>
</ioc:object></ioc:entry></ioc:inactiveObjects>""",
    ("GET", "/system/components"): """<atom:feed xmlns:atom="http://www.w3.org/2005/Atom"><atom:entry>
<atom:id>SAP_BASIS</atom:id><atom:title>816;SP0001</atom:title></atom:entry></atom:feed>""",
    ("GET", "/ddic/domains/zstatus"): """<doma:domain xmlns:doma="http://www.sap.com/dictionary/domain" adtcore:name="ZSTATUS"
 adtcore:description="Status"><doma:content><doma:typeInformation><doma:datatype>CHAR</doma:datatype>
<doma:length>1</doma:length></doma:typeInformation><doma:fixValues><doma:fixValue><doma:low>A</doma:low>
<doma:text>Active</doma:text></doma:fixValue></doma:fixValues></doma:content></doma:domain>""",
    ("GET", "/cts/transportrequests"): """<tm:root xmlns:tm="http://www.sap.com/cts/adt/tm"><tm:workbench><tm:target>
<tm:modifiable><tm:request tm:number="S4HK900001" tm:desc="Sales fix" tm:owner="PATDEV" tm:status="D"
 tm:status_text="Modifiable"><tm:task tm:number="S4HK900002" tm:owner="PATDEV"/></tm:request></tm:modifiable>
</tm:target></tm:workbench></tm:root>""",
    ("GET", "/cts/transportrequests/S4HK900001"): """<tm:root xmlns:tm="http://www.sap.com/cts/adt/tm"><tm:request
 tm:number="S4HK900001" tm:desc="Sales fix" tm:owner="PATDEV" tm:status_text="Modifiable" tm:target="QAS">
<tm:task tm:number="S4HK900002" tm:owner="PATDEV" tm:desc="Sales fix" tm:status_text="Modifiable">
<tm:abap_object tm:pgmid="R3TR" tm:type="PROG" tm:name="ZPROG"/></tm:task></tm:request></tm:root>""",
}


class FakeADT:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def request(self, method, url, params=None, data=None, headers=None, **kw):
        path = urlparse(url).path.replace("/sap/bc/adt", "")
        h = dict(headers or {})
        self.calls.append({"method": method, "path": path, "params": dict(params or {}), "data": data, "headers": h})
        if method != "GET" and h.get("x-csrf-token") != TOKEN:
            return FakeResp(403, text="CSRF", headers={"x-csrf-token": "Required"})
        if path == "/discovery":
            return FakeResp(200, text="<app:service/>", headers={"x-csrf-token": TOKEN})
        text = ANSWERS.get((method, path))
        if text is None:
            return FakeResp(404, text="")
        return FakeResp(200, text=text)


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
    monkeypatch.setenv("S4HC_TENANT_DEV_USER_DESTINATION", "DEV_PP")
    monkeypatch.setenv("S4HC_TENANT_DEV_ALLOWED_USERS", "@example.com")
    monkeypatch.setenv("S4HC_TENANT_DEV_ABAP_WRITES", "true")
    monkeypatch.setenv("S4HC_TENANT_SHARED_DESTINATION", "SHARED_DEV")
    monkeypatch.setenv("S4HC_TENANT_SHARED_ALLOWED_USERS", "@example.com")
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


def test_where_used_lists_the_users_not_their_packages(adt):
    with as_person():
        out = aa.where_used(kit.signed_in(), "PROG", "zprog")
    call = adt.calls[-1]
    assert call["path"] == "/repository/informationsystem/usageReferences"
    assert call["params"] == {"uri": "/sap/bc/adt/programs/programs/zprog"}
    assert out["count"] == 1 and out["used_by"][0] == {"name": "ZUSE", "type": "PROG/P", "package": "ZSALES",
                                                       "description": "Uses & calls",
                                                       "uri": "/sap/bc/adt/programs/programs/zuse"}


def test_where_used_of_a_domain(adt):
    with as_person():
        aa.where_used(kit.signed_in(), "DOMA", "zstatus")
    assert adt.calls[-1]["params"] == {"uri": "/sap/bc/adt/ddic/domains/zstatus"}


def test_syntax_check_of_new_source_saves_nothing(adt):
    with as_person():
        out = aa.syntax_check(kit.signed_in(), "PROG", "ZPROG", source="REPORT zprog.\nWRITE lv_x.")
    body = adt.calls[-1]["data"].decode()
    assert base64.b64encode(b"REPORT zprog.\nWRITE lv_x.").decode() in body and 'chkrun:version="inactive"' in body
    assert out["ok"] is False and out["errors"] == [{"text": 'Field "LV_X" is unknown.', "line": 3, "column": 7}]
    assert out["warnings"] == [{"text": "Unused.", "line": 9, "column": 1}]
    assert [c["method"] for c in adt.calls] == ["GET", "POST"]  # no lock, no PUT


def test_atc_runs_and_reads_the_worklist(adt):
    with as_person():
        out = aa.run_atc(kit.signed_in(), "PROG", "ZPROG")
    assert [(c["method"], c["path"]) for c in adt.calls[1:]] == [
        ("POST", "/atc/worklists"), ("POST", "/atc/runs"), ("GET", "/atc/worklists/WL0001")]
    assert adt.calls[2]["params"] == {"worklistId": "WL0001"}
    assert out["findings"] == [{"priority": "1", "check": "Performance", "message": "SELECT in loop", "line": 12,
                                "column": 0, "uri": "/x"}]


def test_unit_tests_report_passes_and_failures(adt):
    with as_person():
        out = aa.run_unit_tests(kit.signed_in(), "CLAS", "ZCL_SALES")
    assert out["tests"] == 2 and out["failed"] == 1 and out["passed"] == 1
    bad = out["classes"][0]["methods"][1]
    assert bad["method"] == "BAD_CASE" and bad["alerts"][0]["title"] == "Expected 2, got 3"
    assert bad["alerts"][0]["details"] == ["at line 14"]


def test_status_metadata_and_transports(adt):
    with as_person():
        assert aa.inactive_objects(kit.signed_in())["inactive"][0]["name"] == "ZCL_X"
        assert aa.system_info(kit.signed_in())["components"] == [{"component": "SAP_BASIS", "release": "816;SP0001"}]
        dom = aa.get_metadata(kit.signed_in(), "DOMA", "ZSTATUS")
        assert "CHAR" in dom["texts"] and "Active" in dom["texts"]
        tr = aa.list_transports(kit.signed_in(), user="patdev")
        assert adt.calls[-1]["params"]["user"] == "PATDEV"
        assert tr["transports"][0]["number"] == "S4HK900001"
        one = aa.get_transport(kit.signed_in(), "s4hk900001")
        assert one["target"] == "QAS" and one["objects"] == [{"pgmid": "R3TR", "type": "PROG", "name": "ZPROG"}]


@pytest.mark.parametrize("call", [
    lambda c: aa.where_used(c, "PROG", "../etc"),
    lambda c: aa.syntax_check(c, "XYZ", "ZPROG"),
    lambda c: aa.run_atc(c, "PROG", "ZPROG", check_variant="DEFAULT&x=1"),
    lambda c: aa.run_unit_tests(c, "DOMA", "ZSTATUS"),
    lambda c: aa.get_metadata(c, "DEVC", "ZSALES"),
    lambda c: aa.list_transports(c, user="a b"),
    lambda c: aa.list_transports(c, status="X"),
    lambda c: aa.get_transport(c, "S4HK90; DROP"),
])
def test_bad_input_never_reaches_sap(adt, call):
    with as_person(), pytest.raises(S4HCError, match="INVALID_SCOPE"):
        call(kit.signed_in())
    assert adt.calls == []


def test_a_shared_user_is_refused_without_the_opt_in(adt):
    with as_person("shared"), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        aa.run_atc(kit.signed_in(), "PROG", "ZPROG")
    assert adt.calls == []


def test_registered_read_only():
    mcp = FastMCP("t")
    aa.register(mcp)
    tools = asyncio.run(mcp.list_tools())
    assert {t.name for t in tools} == {"abap_where_used", "abap_syntax_check", "abap_run_atc", "abap_run_unit_tests",
                                       "abap_inactive_objects", "abap_system_info", "abap_get_metadata",
                                       "abap_list_transports", "abap_get_transport"}
    assert all(t.annotations.read_only_hint for t in tools if t.name != "abap_run_unit_tests")
    assert not next(t for t in tools if t.name == "abap_run_unit_tests").annotations.read_only_hint


def test_unit_tests_run_only_where_changes_are_on(adt, monkeypatch):
    monkeypatch.delenv("S4HC_TENANT_DEV_ABAP_WRITES")
    with as_person(), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        aa.run_unit_tests(kit.signed_in(), "CLAS", "ZCL_SALES")
    assert adt.calls == []


def test_a_huge_answer_is_refused(adt, monkeypatch):
    big = FakeResp(200, text="x", headers={"Content-Length": str(10 ** 9)})
    monkeypatch.setattr(requests.Session, "request", lambda self, method, url, **kw: (
        adt.request(method, url, **kw) if url.endswith("/discovery") else big))
    with as_person(), pytest.raises(S4HCError, match="QUERY_TOO_LARGE"):
        aa.where_used(kit.signed_in(), "PROG", "ZPROG")

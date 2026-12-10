"""The remaining ADT change tools (src/s4hc/tools/abap_objects.py) against the fake ADT of test_abap_create.py:
domains, data elements, message classes, text elements, service bindings, package moves and BAdIs; the lock /
PUT / unlock / activate order; escaping; the write gates; and bad input. Made-up hosts, people and objects."""

from __future__ import annotations

import asyncio
from urllib.parse import urlparse

import pytest
from fastmcp import FastMCP

import connector_kit as kit
from fake_s4hc import FakeResp
from src.s4hc.errors import S4HCError
from src.s4hc.tools import abap_objects as ao
from test_abap_create import TOKEN, adt, as_person  # noqa: F401  (the fixture and the fake ADT)

CREATES = {"/ddic/domains", "/ddic/dataelements", "/businessservices/bindings", "/enhancements/enhoxhb"}


@pytest.fixture
def fake(adt):  # noqa: F811
    original = adt.request
    adt.publish_answer = "<DATA><SEVERITY>OK</SEVERITY><SHORT_TEXT>Published</SHORT_TEXT></DATA>"

    def request(method, url, params=None, data=None, headers=None, **kw):
        path = urlparse(url).path.replace("/sap/bc/adt", "")
        if method == "POST" and (path in CREATES or path.endswith("jobs") or path == "/refactorings") \
                and (headers or {}).get("x-csrf-token") == TOKEN and "_action" not in (params or {}):
            adt.calls.append({"method": method, "path": path, "params": dict(params or {}), "data": data,
                              "headers": dict(headers or {})})
            if path.endswith("jobs"):
                return FakeResp(200, text=adt.publish_answer)
            if path == "/refactorings" and (params or {}).get("step") == "preview":
                return FakeResp(200, text=data.decode().replace("<generic:title>", "<generic:title>Checked "))
            return FakeResp(200, text="")
        return original(method, url, params=params, data=data, headers=headers, **kw)

    adt.request = request
    return adt


def _order(calls) -> list[str]:
    return [c["params"].get("_action") or c["method"] + " " + c["path"] for c in calls if c["path"] != "/discovery"]


def test_domain_created_with_its_attributes(fake):
    with as_person():
        out = ao.domain(kit.signed_in(), "zd_status", "$tmp", "Status", "char", 1,
                        fixed_values=[{"low": "A", "description": "Active <now>"}, {"low": "I", "description": "Off"}])
    assert _order(fake.calls) == ["POST /ddic/domains", "LOCK", "PUT /ddic/domains/zd_status", "UNLOCK",
                                  "POST /activation"]
    put = next(c for c in fake.calls if c["method"] == "PUT")
    body = put["data"].decode()
    assert "<doma:datatype>CHAR</doma:datatype>" in body and "<doma:length>000001</doma:length>" in body
    assert "<doma:low>A</doma:low>" in body and "Active &lt;now&gt;" in body and "<doma:position>0002" in body
    assert put["params"] == {"lockHandle": "H1"} and out["created"] and out["object_type"] == "DOMA"


def test_domain_update_does_not_create(fake):
    with as_person():
        ao.domain(kit.signed_in(), "ZD_STATUS", "ZSALES", "Status", "NUMC", 2, transport="s4hk900001", create=False)
    assert "POST /ddic/domains" not in _order(fake.calls)
    assert next(c for c in fake.calls if c["method"] == "PUT")["params"]["corrNr"] == "S4HK900001"


def test_data_element_on_a_domain_with_default_labels(fake):
    with as_person():
        ao.data_element(kit.signed_in(), "ZE_STATUS", "$TMP", "Order status flag", domain_name="ZD_STATUS")
    body = next(c for c in fake.calls if c["method"] == "PUT")["data"].decode()
    assert "<dtel:typeKind>domain</dtel:typeKind><dtel:typeName>ZD_STATUS</dtel:typeName>" in body
    assert "<dtel:shortFieldLabel>Order stat</dtel:shortFieldLabel>" in body
    assert "<dtel:headingFieldLabel>Order status flag</dtel:headingFieldLabel>" in body


def test_message_class_messages_replace_the_list(fake):
    with as_person():
        out = ao.message_class(kit.signed_in(), "ZMSG", "$TMP", "Messages",
                               [{"number": "001", "text": 'Order &1 "done"'}, {"number": "002", "text": "x",
                                                                                "self_explanatory": False}])
    body = next(c for c in fake.calls if c["method"] == "PUT")["data"].decode()
    assert 'mc:msgno="001" mc:msgtext="Order &amp;1 &quot;done&quot;" mc:selfexplainatory="true"' in body
    assert 'mc:msgno="002" mc:msgtext="x" mc:selfexplainatory="false"' in body and out["messages"] == 2


def test_text_elements_one_lock_for_all_parts(fake):
    with as_person():
        out = ao.text_elements(kit.signed_in(), "ZPROG", symbols={"001": "Hello"}, selections={"p_date": "Date"},
                               headings="Sales list")
    assert _order(fake.calls) == ["LOCK", "PUT /textelements/programs/zprog/source/symbols",
                                  "PUT /textelements/programs/zprog/source/selections",
                                  "PUT /textelements/programs/zprog/source/headings", "UNLOCK", "POST /activation"]
    puts = {c["path"].rsplit("/", 1)[-1]: c["data"].decode() for c in fake.calls if c["method"] == "PUT"}
    assert puts["symbols"] == "@MaxLength:5\n001=Hello\n" and puts["selections"] == "P_DATE  =Date\n"
    assert puts["headings"] == "listHeader=Sales list\n" and out["updated"] == ["symbols", "selections", "headings"]


def test_service_binding_created_then_published(fake):
    with as_person():
        out = ao.service_binding(kit.signed_in(), "ZUI_TRAVEL_O4", "$TMP", "Travel", "ZSD_TRAVEL")
        pub = ao.publish_service_binding(kit.signed_in(), "ZUI_TRAVEL_O4")
    body = next(c for c in fake.calls if c["path"] == "/businessservices/bindings")["data"].decode()
    assert '<srvb:serviceDefinition adtcore:name="ZSD_TRAVEL"/>' in body and 'srvb:category="0"' in body
    job = next(c for c in fake.calls if c["path"].endswith("publishjobs"))
    assert job["path"] == "/businessservices/odatav4/publishjobs"
    assert job["params"] == {"servicename": "ZUI_TRAVEL_O4", "serviceversion": "0001"}
    assert out["created"] and pub["published"] is True


def test_a_failed_publish_says_so(fake):
    fake.publish_answer = "<DATA><SEVERITY>ERROR</SEVERITY><SHORT_TEXT>Not active</SHORT_TEXT></DATA>"
    with as_person():
        out = ao.publish_service_binding(kit.signed_in(), "ZUI_X", "V2", unpublish=True)
    assert out["unpublished"] is False
    assert fake.calls[-1]["path"] == "/businessservices/odatav2/unpublishjobs"


def test_change_package_previews_then_executes(fake):
    with as_person():
        out = ao.change_package(kit.signed_in(), "CLAS", "ZCL_A", "$TMP", "ZSALES", transport="S4HK900001")
    preview, execute = [c for c in fake.calls if c["path"] == "/refactorings"]
    assert preview["params"]["step"] == "preview" and execute["params"] == {"step": "execute"}
    assert b"Checked Change Package" in execute["data"]
    assert b"<changepackage:newPackage>ZSALES</changepackage:newPackage>" in preview["data"] and out["moved"]


def test_badi_implementation_created_and_activated(fake):
    with as_person():
        ao.badi_implementation(kit.signed_in(), "ZEI_SHIP", "$TMP", "Shipping", "ES_SHIP", "BADI_SHIP", "ZBI_SHIP",
                               "ZCL_SHIP")
    body = next(c for c in fake.calls if c["path"] == "/enhancements/enhoxhb")["data"].decode()
    assert '<enho:implementingClass adtcore:name="ZCL_SHIP"/>' in body and 'enho:name="ZBI_SHIP"' in body
    assert _order(fake.calls)[-1] == "POST /activation"


@pytest.mark.parametrize("call", [
    lambda c: ao.domain(c, "ZD", "$TMP", "d", "CH AR"),
    lambda c: ao.domain(c, "ZD", "$TMP", "d", "CHAR", -1),
    lambda c: ao.domain(c, "ZD", "$TMP", "d", "CHAR", 1, fixed_values=[{"low": ""}]),
    lambda c: ao.domain(c, "ZD", "$TMP", "d", "CHAR", 1, fixed_values=[{"low": "A"}] * 501),
    lambda c: ao.data_element(c, "ZE", "$TMP", "d"),
    lambda c: ao.data_element(c, "ZE", "$TMP", "d", domain_name="ZD", data_type="CHAR"),
    lambda c: ao.data_element(c, "ZE", "$TMP", "d", domain_name="ZD", labels={"short": "x" * 11}),
    lambda c: ao.message_class(c, "ZMSG", "$TMP", "d", []),
    lambda c: ao.message_class(c, "ZMSG", "$TMP", "d", [{"number": "1", "text": "x"}]),
    lambda c: ao.message_class(c, "ZMSG", "$TMP", "d", [{"number": "001", "text": "x"}] * 2),
    lambda c: ao.text_elements(c, "ZPROG"),
    lambda c: ao.text_elements(c, "ZPROG", symbols={"1": "x"}),
    lambda c: ao.text_elements(c, "ZPROG", selections={"p'x": "x"}),
    lambda c: ao.service_binding(c, "ZUI", "$TMP", "d", "ZSD", binding_type="REST"),
    lambda c: ao.publish_service_binding(c, "ZUI", "V3"),
    lambda c: ao.change_package(c, "CLAS", "ZCL_A", "ZSALES", "$TMP"),
    lambda c: ao.change_package(c, "CLAS", "ZCL_A", "ZSALES", "ZSALES"),
    lambda c: ao.change_package(c, "XYZ", "ZCL_A", "$TMP", "ZSALES"),
    lambda c: ao.badi_implementation(c, "ZEI", "$TMP", "d", "ES", "BADI", "../x", "ZCL"),
])
def test_bad_input_never_reaches_sap(fake, call):
    with as_person(), pytest.raises(S4HCError, match="INVALID_SCOPE"):
        call(kit.signed_in())
    assert fake.calls == []


def test_a_transport_other_than_the_lock_s_changes_nothing(fake):
    original = fake.request

    def locked_elsewhere(method, url, params=None, **kw):
        if (params or {}).get("_action") == "LOCK":
            fake.calls.append({"method": method, "path": urlparse(url).path, "params": params, "data": None,
                               "headers": {}})
            fake.locked = True
            return FakeResp(200, text="<DATA><LOCK_HANDLE>H1</LOCK_HANDLE><CORRNR>S4HK900009</CORRNR></DATA>")
        return original(method, url, params=params, **kw)

    fake.request = locked_elsewhere
    with as_person(), pytest.raises(S4HCError, match="S4HK900009"):
        ao.message_class(kit.signed_in(), "ZMSG", "ZSALES", "d", [{"number": "001", "text": "x"}],
                         transport="S4HK900001")
    assert not any(c["method"] == "PUT" for c in fake.calls) and not fake.locked


def test_only_dev_clients_with_writes_on(fake, monkeypatch):
    with as_person("qas"), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        ao.domain(kit.signed_in(), "ZD", "$TMP", "d", "CHAR", 1)
    monkeypatch.delenv("S4HC_ABAP_WRITES")
    with as_person(), pytest.raises(S4HCError, match="DISABLED"):
        ao.publish_service_binding(kit.signed_in(), "ZUI")
    assert fake.calls == []


def test_registered_tools_and_hints():
    mcp = FastMCP("t")
    ao.register(mcp)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert set(tools) == {"abap_save_domain", "abap_save_data_element", "abap_save_message_class",
                          "abap_save_text_elements", "abap_create_service_binding", "abap_publish_service_binding",
                          "abap_change_package", "abap_create_badi_implementation"}
    assert tools["abap_change_package"].annotations.destructive_hint is True
    assert tools["abap_publish_service_binding"].annotations.destructive_hint is True
    assert tools["abap_create_badi_implementation"].annotations.destructive_hint is False


def test_a_publish_without_a_status_is_not_a_success(fake):
    fake.publish_answer = ""
    with as_person():
        out = ao.publish_service_binding(kit.signed_in(), "ZUI_X")
    assert out["published"] is False and "no status" in out["note"]


def test_change_package_stops_on_a_preview_error(fake):
    original = fake.request

    def refused(method, url, params=None, data=None, **kw):
        if (params or {}).get("step") == "preview":
            fake.calls.append({"method": method, "path": "/refactorings", "params": params, "data": data,
                               "headers": {}})
            return FakeResp(200, text='<generic:genericRefactoring><msg type="E"><shortText>'
                                      "Wrong transport</shortText></msg></generic:genericRefactoring>")
        return original(method, url, params=params, data=data, **kw)

    fake.request = refused
    with as_person(), pytest.raises(S4HCError, match="Nothing was moved"):
        ao.change_package(kit.signed_in(), "CLAS", "ZCL_A", "$TMP", "ZSALES", transport="S4HK900001")
    assert not any(c["params"].get("step") == "execute" for c in fake.calls)


def test_change_package_reports_a_failed_execute(fake):
    original = fake.request

    def failed(method, url, params=None, data=None, **kw):
        if (params or {}).get("step") == "execute":
            fake.calls.append({"method": method, "path": "/refactorings", "params": params, "data": data,
                               "headers": {}})
            return FakeResp(200, text='<x><chkrun:checkMessage chkrun:type="E" chkrun:shortText="Locked"/></x>')
        return original(method, url, params=params, data=data, **kw)

    fake.request = failed
    with as_person():
        out = ao.change_package(kit.signed_in(), "CLAS", "ZCL_A", "$TMP", "ZSALES")
    assert out["moved"] is False

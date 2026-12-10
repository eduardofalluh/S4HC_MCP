"""ABAP lookups (src/s4hc/tools/abap_lookup.py) against the fake ADT of test_abap_analysis.py: CDS and other
object dependencies, transactions (TSTC only with data preview on), type info, the read gate and bad input.
Made-up hosts, people and objects."""

from __future__ import annotations

import asyncio

import pytest
from fastmcp import FastMCP

import connector_kit as kit
from src.s4hc.errors import S4HCError
from src.s4hc.tools import abap_lookup as al
from test_abap_analysis import ANSWERS, adt, as_person  # noqa: F401  (the fixture and the fake ADT)

DDL = """@AbapCatalog.viewEnhancementCategory: [#NONE]
// from ZCOMMENTED
define view entity ZI_TRAVEL as select from ztravel as t
  inner join ZI_AGENCY as a on a.id = t.agency
  association [0..*] to ZI_BOOKING as _Booking on _Booking.travel = t.id
  composition [0..*] of ZI_STEP as _Step
  association to parent ZI_ROOT as _Root on _Root.id = t.root
{ key t.id, 'from ZQUOTED' as note, _Booking, _Step, _Root }"""
NETWORK = """<oro:networkResponse xmlns:oro="http://www.sap.com/adt/objectrelations"
 xmlns:adtcore="http://www.sap.com/adt/core"><oro:objectReference adtcore:name="ZCL_A" adtcore:type="CLAS/OC"
 adtcore:uri="/sap/bc/adt/oo/classes/zcl_a"/><oro:objectReference adtcore:name="ZIF_SALES" adtcore:type="INTF/OI"
 adtcore:uri="/sap/bc/adt/oo/interfaces/zif_sales" adtcore:description="Sales &amp; more"/></oro:networkResponse>"""
SEARCH = """<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core">
<adtcore:objectReference adtcore:uri="/sap/bc/adt/vit/wb/object_type/trant/object_name/ZSALES1"
 adtcore:type="TRAN/T" adtcore:name="ZSALES1" adtcore:packageName="ZSALES" adtcore:description="Sales list"/>
<adtcore:objectReference adtcore:type="TRAN/T" adtcore:name="ZSALES10"/></adtcore:objectReferences>"""
TSTC = """<dataPreview:tableData xmlns:dataPreview="http://www.sap.com/adt/dataPreview">
<dataPreview:columns><dataPreview:metadata dataPreview:name="PGMNA"/><dataPreview:dataSet>
<dataPreview:data>ZSALES_LIST</dataPreview:data></dataPreview:dataSet></dataPreview:columns>
<dataPreview:columns><dataPreview:metadata dataPreview:name="DYPNO"/><dataPreview:dataSet>
<dataPreview:data>1000</dataPreview:data></dataPreview:dataSet></dataPreview:columns></dataPreview:tableData>"""
ELEMENTINFO = """<abapsource:elementInfo xmlns:abapsource="http://www.sap.com/adt/abapsource"
 xmlns:adtcore="http://www.sap.com/adt/core" adtcore:name="ZTRAVEL" adtcore:type="TABL/DT">
<abapsource:properties><abapsource:entry abapsource:key="description">Travel</abapsource:entry></abapsource:properties>
<abapsource:elementInfo adtcore:name="ID" adtcore:type="TABL/DTF"/>
<abapsource:elementInfo adtcore:name="AGENCY" adtcore:type="TABL/DTF"/></abapsource:elementInfo>"""
DTEL = """<blue:wbobj xmlns:blue="http://www.sap.com/wbobj/dictionary/dtel"><dtel:dataElement
 xmlns:dtel="http://www.sap.com/adt/dictionary/dataelements"><dtel:typeKind>domain</dtel:typeKind>
<dtel:typeName>ZD_STATUS</dtel:typeName><dtel:shortFieldLabel>Status</dtel:shortFieldLabel>
</dtel:dataElement></blue:wbobj>"""
EXTRA = {("GET", "/ddic/ddl/sources/zi_travel/source/main"): DDL, ("POST", "/objectrelations/network"): NETWORK,
         ("GET", "/repository/informationsystem/search"): SEARCH, ("POST", "/datapreview/freestyle"): TSTC,
         ("GET", "/ddic/ddl/elementinfo"): ELEMENTINFO, ("GET", "/ddic/dataelements/ze_status"): DTEL}


@pytest.fixture
def fake(adt):  # noqa: F811
    ANSWERS.update(EXTRA)
    yield adt
    for k in EXTRA:
        ANSWERS.pop(k, None)


def test_cds_dependencies_from_the_source(fake):
    with as_person():
        out = al.object_dependencies(kit.signed_in(), "DDLS", "zi_travel", related_to="zi_agency")
    assert out["data_sources"] == ["ZTRAVEL", "ZI_AGENCY"]
    assert out["associations"] == ["ZI_BOOKING", "ZI_STEP", "ZI_ROOT"]
    assert out["relation_exists"] is True and all(c["method"] == "GET" for c in fake.calls)


def test_other_objects_through_the_relations_network(fake):
    with as_person():
        out = al.object_dependencies(kit.signed_in(), "CLAS", "ZCL_A", related_to="ZIF_OTHER")
    call = next(c for c in fake.calls if c["path"] == "/objectrelations/network")
    assert b'adtcore:uri="/sap/bc/adt/oo/classes/zcl_a" adtcore:type="CLAS/OC"' in call["data"]
    assert out["related"] == [{"name": "ZIF_SALES", "type": "INTF/OI", "uri": "/sap/bc/adt/oo/interfaces/zif_sales",
                               "description": "Sales & more"}]
    assert out["relation_exists"] is False


def test_transaction_with_its_program_when_data_preview_is_on(fake, monkeypatch):
    monkeypatch.setenv("S4HC_TENANT_DEV_ABAP_DATA_PREVIEW", "true")
    with as_person():
        out = al.transaction(kit.signed_in(), "zsales1")
    sql = [c["data"] for c in fake.calls if c["path"] == "/datapreview/freestyle"]
    assert sql == [b"SELECT pgmna, dypno FROM tstc WHERE tcode = 'ZSALES1'",
                   b"SELECT param FROM tstcp WHERE tcode = 'ZSALES1'"]
    assert out["description"] == "Sales list" and out["package"] == "ZSALES"
    assert out["program"] == "ZSALES_LIST" and out["screen"] == "1000"


def test_transaction_without_data_preview_reads_no_table(fake):
    with as_person():
        out = al.transaction(kit.signed_in(), "ZSALES1")
    assert out["program"] is None and "TSTC" in out["note"]
    assert not any(c["path"] == "/datapreview/freestyle" for c in fake.calls)


def test_unknown_transaction(fake):
    with as_person(), pytest.raises(S4HCError, match="No transaction ZNOPE"):
        al.transaction(kit.signed_in(), "ZNOPE")


def test_type_info_from_element_info(fake):
    with as_person():
        out = al.type_info(kit.signed_in(), "ztravel")
    assert out["kind"] == "TABL/DT" and out["properties"] == {"description": "Travel"}
    assert [c["name"] for c in out["components"]] == ["ID", "AGENCY"]


def test_type_info_falls_back_to_the_data_element(fake):
    ANSWERS.pop(("GET", "/ddic/ddl/elementinfo"))
    with as_person():
        out = al.type_info(kit.signed_in(), "ZE_STATUS")
    assert out["kind"] == "DTEL" and out["properties"]["typeName"] == "ZD_STATUS"
    with as_person(), pytest.raises(S4HCError, match="No dictionary type ZNONE"):
        al.type_info(kit.signed_in(), "ZNONE")


@pytest.mark.parametrize("call", [
    lambda c: al.transaction(c, "VA01'; DELETE"),
    lambda c: al.transaction(c, ""),
    lambda c: al.object_dependencies(c, "XYZ", "ZCL_A"),
    lambda c: al.object_dependencies(c, "DDLS", "../x"),
    lambda c: al.object_dependencies(c, "CLAS", "ZCL_A", related_to="a b"),
    lambda c: al.type_info(c, "a'b"),
])
def test_bad_input_never_reaches_sap(fake, call):
    with as_person(), pytest.raises(S4HCError, match="INVALID_SCOPE"):
        call(kit.signed_in())
    assert fake.calls == []


def test_registered_read_only():
    mcp = FastMCP("t")
    al.register(mcp)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert set(tools) == {"abap_object_dependencies", "abap_transaction", "abap_type_info"}
    assert all(t.annotations.read_only_hint for t in tools.values())

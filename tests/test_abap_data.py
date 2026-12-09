"""ABAP data preview (src/s4hc/tools/abap_data.py): off unless the client switches it on, one SELECT only, rows
parsed from SAP's column-wise answer, and neither SQL nor rows in the audit line. Made-up hosts, people, data."""

from __future__ import annotations

import logging
import secrets

import pytest

import connector_kit as kit
from fake_s4hc import FakeResp
from src.s4hc.errors import S4HCError
from src.s4hc.tools import abap_data as ad
from test_abap_analysis import ANSWERS, adt, as_person  # noqa: F401  (the fixture and the fake ADT)

PREVIEW = """<dataPreview:tableData xmlns:dataPreview="http://www.sap.com/adt/dataPreview">
<dataPreview:totalRows>2</dataPreview:totalRows>
<dataPreview:columns><dataPreview:metadata dataPreview:name="MANDT" dataPreview:type="C"/>
<dataPreview:dataSet><dataPreview:data>000</dataPreview:data><dataPreview:data>100</dataPreview:data></dataPreview:dataSet>
</dataPreview:columns>
<dataPreview:columns><dataPreview:metadata dataPreview:name="MTEXT"/>
<dataPreview:dataSet><dataPreview:data>SAP &amp; Co</dataPreview:data><dataPreview:data/></dataPreview:dataSet>
</dataPreview:columns></dataPreview:tableData>"""


@pytest.fixture
def preview(adt, monkeypatch):  # noqa: F811
    monkeypatch.setenv("S4HC_TENANT_DEV_ABAP_DATA_PREVIEW", "true")
    ANSWERS[("POST", "/datapreview/freestyle")] = PREVIEW
    ANSWERS[("POST", "/datapreview/ddic")] = PREVIEW
    yield adt
    ANSWERS.pop(("POST", "/datapreview/freestyle"))
    ANSWERS.pop(("POST", "/datapreview/ddic"))


def test_sql_returns_rows(preview):
    with as_person():
        out = ad.execute_sql(kit.signed_in(), "SELECT mandt, mtext FROM t000", max_rows=10)
    call = preview.calls[-1]
    assert call["path"] == "/datapreview/freestyle" and call["params"] == {"rowNumber": 10}
    assert call["data"] == b"SELECT mandt, mtext FROM t000"
    assert out["columns"] == ["MANDT", "MTEXT"]
    assert out["rows"] == [{"MANDT": "000", "MTEXT": "SAP & Co"}, {"MANDT": "100", "MTEXT": ""}]


def test_periods_in_literals_and_a_trailing_one_are_fine(preview):
    with as_person():
        ad.execute_sql(kit.signed_in(), "SELECT * FROM t000 WHERE mtext = 'a. b' AND x = 1.5.")
    assert preview.calls[-1]["data"] == b"SELECT * FROM t000 WHERE mtext = 'a. b' AND x = 1.5"


def test_never_through_a_shared_user(preview, monkeypatch):
    monkeypatch.setenv("S4HC_TENANT_SHARED_ABAP_SHARED_READS", "true")
    monkeypatch.setenv("S4HC_TENANT_SHARED_ABAP_DATA_PREVIEW", "true")
    with as_person("shared"), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        ad.table_contents(kit.signed_in(), "T000")
    assert preview.calls == []


def test_table_contents(preview):
    with as_person():
        out = ad.table_contents(kit.signed_in(), "t000")
    assert preview.calls[-1]["params"] == {"rowNumber": 100, "ddicEntityName": "T000"}
    assert out["count"] == 2


def test_off_unless_the_client_switches_it_on(adt):  # noqa: F811
    with as_person(), pytest.raises(S4HCError, match="ABAP_DATA_PREVIEW"):
        ad.table_contents(kit.signed_in(), "T000")
    assert adt.calls == []


@pytest.mark.parametrize("sql", ["", "DELETE FROM t000", "WITH +a AS ( SELECT * FROM t000 ) SELECT * FROM +a",
                                 "SELECT * FROM t000; SELECT * FROM usr02", "SELECT " + "x" * 10_001,
                                 "SELECT SINGLE mandt FROM t000 INTO @DATA(x). DELETE FROM t000.",
                                 "SELECT a FROM t000 WHERE b = c.DELETE FROM t000"])
def test_only_one_select(preview, sql):
    with as_person(), pytest.raises(S4HCError, match="INVALID_SCOPE"):
        ad.execute_sql(kit.signed_in(), sql)
    assert preview.calls == []


def test_neither_sql_nor_rows_in_the_audit_line(preview, caplog):
    from test_tenants import run_middleware

    marker = "zz" + secrets.token_hex(6)
    with caplog.at_level(logging.INFO, logger="s4hc-mcp.audit"):
        run_middleware(kit.signed_in(), "abap_execute_sql", {"tenant": "dev", "sql": f"SELECT * FROM t000 WHERE "
                                                             f"mtext = '{marker}'"}, lambda c: "ok")
    line = next(r.getMessage() for r in caplog.records if "AUDIT" in r.getMessage())
    assert marker not in line and "abap_execute_sql" in line

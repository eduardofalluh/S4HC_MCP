"""Read-only ABAP development tools (src/s4hc/tools/abap.py) against a fake ADT backend."""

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
from src.s4hc.tools import abap

SEARCH_XML = """<?xml version="1.0" encoding="utf-8"?>
<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core">
  <adtcore:objectReference adtcore:uri="/sap/bc/adt/oo/classes/zcl_sales" adtcore:type="CLAS/OC"
    adtcore:name="ZCL_SALES" adtcore:packageName="ZSALES" adtcore:description="Sales &amp; orders"/>
  <adtcore:objectReference adtcore:uri="/sap/bc/adt/programs/programs/zsales_report" adtcore:type="PROG/P"
    adtcore:name="ZSALES_REPORT" adtcore:packageName="ZOTHER" adtcore:description="Report"/>
</adtcore:objectReferences>"""
PACKAGE_XML = """<?xml version="1.0" encoding="utf-8"?>
<pak:package xmlns:pak="http://www.sap.com/adt/packages" xmlns:adtcore="http://www.sap.com/adt/core"
  adtcore:name="ZSALES" adtcore:description="Sales" adtcore:responsible="DEVELOPER1">
  <pak:superPackage adtcore:name="ZROOT"/>
  <pak:transport><pak:softwareComponent pak:name="HOME"/><pak:transportLayer pak:name="ZDEV"/></pak:transport>
</pak:package>"""


class FakeADT:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.status = 200

    def get(self, session, url, params=None, headers=None, timeout=None, **kw):
        u = urlparse(url)
        self.calls.append({"path": u.path, "params": dict(params or {}), "host": u.netloc,
                           "proxies": dict(session.proxies or {})})
        if self.status != 200:
            return FakeResp(self.status, text="denied")
        if u.path.endswith("/repository/informationsystem/search"):
            return FakeResp(200, text=SEARCH_XML)
        if "/packages/" in u.path:
            return FakeResp(200, text=PACKAGE_XML)
        if u.path.startswith("/sap/bc/adt/"):
            return FakeResp(200, text="\n".join(f"line {i}" for i in range(1, 31)))
        return FakeResp(404, text="")


class FakeDestinations:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    def resolve(self, name, user_jwt=None):
        self.calls.append((name, user_jwt))
        return sap_auth.SapTarget(base_url="http://s4dev.client.internal:443", headers={"Authorization": "Bearer x"},
                                  expires_at=time.time() + 600, proxy_url="http://connectivity-proxy:20003")


@pytest.fixture(autouse=True)
def env(monkeypatch):
    kit.connector_env(monkeypatch)
    monkeypatch.setattr(connector, "_fetch_jwks", lambda base: kit.jwks())
    connector._KEYS.clear()
    connector._signin.cache_clear()
    access_files.reset()
    graph.reset()
    monkeypatch.setenv("S4HC_TENANT_RISE_USER_DESTINATION", "RISE_DEV_PP")
    monkeypatch.setenv("S4HC_TENANT_RISE_ALLOWED_USERS", "@example.com")
    monkeypatch.setenv("S4HC_TENANT_SHARED_DESTINATION", "SHARED_DEV")
    monkeypatch.setenv("S4HC_TENANT_SHARED_ALLOWED_USERS", "@example.com")
    kit.tenant_env(monkeypatch, "lutron", "comm_lutron", secrets.token_urlsafe(12), allowed="@example.com")
    adt, dests = FakeADT(), FakeDestinations()
    monkeypatch.setattr(requests.Session, "get", lambda self, url, **kw: adt.get(self, url, **kw))
    monkeypatch.setattr(sap_auth, "destination_service", lambda: dests)
    dependencies._cached.clear()
    yield adt, dests
    connector._signin.cache_clear()


@contextlib.contextmanager
def as_person(tenant_name, email="pat@example.com"):
    tok = kit.token(email)
    t = tenants.configured()[tenant_name]
    a, b, c = tenants.CURRENT.set(t), tenants.PERSON.set(email), tenants.PERSON_TOKEN.set(tok)
    try:
        yield tok
    finally:
        tenants.CURRENT.reset(a)
        tenants.PERSON.reset(b)
        tenants.PERSON_TOKEN.reset(c)


def test_search_reads_the_repository_as_the_developer(env):
    adt, dests = env
    with as_person("rise") as tok:
        out = abap.search_objects(kit.signed_in(), "zcl_sales*", object_type="CLAS/OC", max_results=900)
    assert dests.calls[-1] == ("RISE_DEV_PP", tok)  # their own token, through principal propagation
    call = adt.calls[-1]
    assert call["path"] == "/sap/bc/adt/repository/informationsystem/search"
    assert call["params"] == {"operation": "quickSearch", "query": "ZCL_SALES*", "maxResults": 500,
                              "objectType": "CLAS/OC"}
    assert call["proxies"].get("http") == "http://connectivity-proxy:20003"
    assert out["count"] == 2 and out["objects"][0] == {
        "name": "ZCL_SALES", "type": "CLAS/OC", "package": "ZSALES", "description": "Sales & orders",
        "uri": "/sap/bc/adt/oo/classes/zcl_sales"}
    assert "data" in out["data_notice"]


def test_search_filters_by_package(env):
    with as_person("rise"):
        out = abap.search_objects(kit.signed_in(), "*", package="zsales")
    assert [o["name"] for o in out["objects"]] == ["ZCL_SALES"]


@pytest.mark.parametrize("kind,extra,path", [
    ("CLAS", {}, "/sap/bc/adt/oo/classes/zcl_sales/source/main"),
    ("CLAS", {"include": "testclasses"}, "/sap/bc/adt/oo/classes/zcl_sales/includes/testclasses"),
    ("INTF", {}, "/sap/bc/adt/oo/interfaces/zcl_sales/source/main"),
    ("PROG", {}, "/sap/bc/adt/programs/programs/zcl_sales/source/main"),
    ("DDLS", {}, "/sap/bc/adt/ddic/ddl/sources/zcl_sales/source/main"),
    ("TABL", {}, "/sap/bc/adt/ddic/tables/zcl_sales/source/main"),
    ("FUNC", {"function_group": "zfg"}, "/sap/bc/adt/functions/groups/zfg/fmodules/zcl_sales/source/main"),
])
def test_source_paths(env, kind, extra, path):
    adt, _ = env
    with as_person("rise"):
        out = abap.get_source(kit.signed_in(), kind, "zcl_sales", max_lines=10, **extra)
    assert adt.calls[-1]["path"] == path
    assert out["total_lines"] == 30 and out["truncated"] and out["source"].splitlines()[-1] == "line 10"


def test_a_namespace_is_encoded_not_a_path(env):
    adt, _ = env
    with as_person("rise"):
        abap.get_source(kit.signed_in(), "CLAS", "/ACME/CL_X")
    assert adt.calls[-1]["path"] == "/sap/bc/adt/oo/classes/%2Facme%2Fcl_x/source/main"


@pytest.mark.parametrize("call", [
    lambda c: abap.get_source(c, "CLAS", "../../system/users"),
    lambda c: abap.get_source(c, "CLAS", "ZCL_X?a=b"),
    lambda c: abap.get_source(c, "XYZ", "ZCL_X"),
    lambda c: abap.get_source(c, "FUNC", "Z_FM"),
    lambda c: abap.get_source(c, "PROG", "ZPROG", include="testclasses"),
    lambda c: abap.search_objects(c, "ZCL_X&operation=delete"),
    lambda c: abap.search_objects(c, "ZCL*", object_type="CLAS/OC&x=1"),
    lambda c: abap.get_package(c, "Z PKG"),
])
def test_bad_input_never_reaches_sap(env, call):
    adt, _ = env
    with as_person("rise"), pytest.raises(S4HCError, match="INVALID_SCOPE"):
        call(kit.signed_in())
    assert adt.calls == []


def test_package_attributes(env):
    with as_person("rise"):
        out = abap.get_package(kit.signed_in(), "zsales")
    assert {k: out[k] for k in ("package", "description", "responsible", "super_package", "software_component",
                                "transport_layer")} == {
        "package": "ZSALES", "description": "Sales", "responsible": "DEVELOPER1", "super_package": "ZROOT",
        "software_component": "HOME", "transport_layer": "ZDEV"}


@pytest.mark.parametrize("client", ["lutron", "shared"])
def test_on_the_connector_only_the_developer_themselves(env, client):
    adt, dests = env
    with as_person(client), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE") as exc:
        abap.get_source(kit.signed_in(), "CLAS", "ZCL_X")
    assert "USER_DESTINATION" in str(exc.value)
    assert adt.calls == [] and dests.calls == []


@pytest.mark.parametrize("status,code,text", [(403, "SAP_FORBIDDEN", "S_DEVELOP"), (404, "SAP_NOT_FOUND", "/sap/bc/adt")])
def test_sap_refusals_say_what_to_check(env, status, code, text):
    adt, _ = env
    adt.status = status
    with as_person("rise"), pytest.raises(S4HCError, match=code) as exc:
        abap.get_source(kit.signed_in(), "CLAS", "ZCL_X")
    assert text in str(exc.value) and "arrangement" not in str(exc.value)


def test_a_local_mcp_uses_its_own_configuration(monkeypatch, env):
    adt, _ = env
    monkeypatch.delenv("S4HC_SIGNIN_INSTANCE")
    t = tenants.configured()["lutron"]
    token = tenants.CURRENT.set(t)
    try:
        abap.get_source(None, "PROG", "ZPROG")
    finally:
        tenants.CURRENT.reset(token)
    assert adt.calls[-1]["host"] == "lutron-api.s4hana.cloud.sap"


def test_registered_read_only():
    mcp = FastMCP("t")
    abap.register(mcp)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert set(tools) == {"abap_search_objects", "abap_get_source", "abap_get_package"}
    assert all(t.annotations.read_only_hint for t in tools.values())
    assert all("tenant" in t.parameters["properties"] for t in tools.values())


def test_the_audit_line_names_the_object_read(caplog):
    import logging

    from test_tenants import run_middleware

    ctx = kit.signed_in("pat@example.com")
    with caplog.at_level(logging.INFO, logger="s4hc-mcp.audit"):
        run_middleware(ctx, "abap_get_source", {"tenant": "rise", "object_type": "CLAS", "name": "ZCL_SALES"},
                       lambda c: "ok")
    line = next(r.getMessage() for r in caplog.records if "AUDIT" in r.getMessage())
    assert "tool=abap_get_source" in line and "ZCL_SALES" in line and "CLAS" in line


def test_a_shared_destination_reads_only_when_the_client_opts_in(env, monkeypatch, caplog):
    """CodeGenie's SAP_BACKEND pattern: one technical user, reads only, the person still in the audit line."""
    adt, dests = env
    monkeypatch.setenv("S4HC_TENANT_TDD_DESTINATION", "SAP_BACKEND")
    monkeypatch.setenv("S4HC_TENANT_TDD_ALLOWED_USERS", "@example.com")
    monkeypatch.setenv("S4HC_TENANT_TDD_ABAP_SHARED_READS", "true")
    monkeypatch.setenv("S4HC_TENANT_TDD_ABAP_WRITES", "true")
    monkeypatch.setenv("S4HC_ABAP_WRITES", "true")
    with as_person("tdd"):
        abap.get_source(kit.signed_in(), "CLAS", "ZCL_X")
        assert dests.calls[-1] == ("SAP_BACKEND", None)  # the shared user, no person token sent
        from src.s4hc.tools import abap_write
        with pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):  # never a change as the shared user
            abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.")
    assert all(c["path"] != "/sap/bc/adt/discovery" for c in adt.calls)

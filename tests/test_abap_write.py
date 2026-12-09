"""ABAP write tools (src/s4hc/tools/abap_write.py) against a fake ADT that keeps locks and a CSRF token."""

from __future__ import annotations

import asyncio
import contextlib
import logging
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
from src.s4hc.tools import abap_write

TOKEN = "csrf-" + secrets.token_hex(4)
ACTIVATION_ERR = """<chkl:messages xmlns:chkl="http://www.sap.com/abapxml/checklist">
<msg objDescr="Class ZCL_SALES" type="E" line="1" href="/sap/bc/adt/oo/classes/zcl_sales/source/main#start=12,4">
<shortText><txt>"LV_X" is unknown.</txt></shortText></msg>
<msg type="W" line="1"><shortText><txt>Unused variable.</txt></shortText></msg></chkl:messages>"""


class FakeADT:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.lock_status = 200
        self.put_status = 200
        self.corrnr = "S4HK900001"
        self.activation = ""
        self.locked = False

    def request(self, session, method, url, params=None, data=None, headers=None, **kw):
        u = urlparse(url)
        h = dict(headers or {})
        self.calls.append({"method": method, "path": u.path, "params": dict(params or {}), "headers": h,
                           "data": data})
        if method != "GET" and h.get("x-csrf-token") != TOKEN:
            return FakeResp(403, text="CSRF", headers={"x-csrf-token": "Required"})
        if u.path.endswith("/discovery"):
            return FakeResp(200, text="<app:service/>", headers={"x-csrf-token": TOKEN})
        action = (params or {}).get("_action")
        if action == "LOCK":
            if self.lock_status != 200:
                return FakeResp(self.lock_status, text="<message>Object is locked by user OTHERDEV</message>")
            self.locked = True
            return FakeResp(200, text=f"<DATA><LOCK_HANDLE>H123</LOCK_HANDLE><CORRNR>{self.corrnr}</CORRNR></DATA>")
        if action == "UNLOCK":
            self.locked = False
            return FakeResp(200, text="")
        if method == "PUT":
            assert self.locked and (params or {}).get("lockHandle") == "H123"
            return FakeResp(self.put_status, text="<message>Syntax problem</message>" if self.put_status != 200 else "")
        if u.path.endswith("/activation"):
            return FakeResp(200, text=self.activation)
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
    for name, var, value in (("DEV", "USER_DESTINATION", "DEV_PP"), ("QAS", "USER_DESTINATION", "QAS_PP"),
                             ("SHARED", "DESTINATION", "SHARED_DEV")):
        monkeypatch.setenv(f"S4HC_TENANT_{name}_{var}", value)
        monkeypatch.setenv(f"S4HC_TENANT_{name}_ALLOWED_USERS", "@example.com")
    monkeypatch.setenv("S4HC_TENANT_DEV_ABAP_WRITES", "true")
    monkeypatch.setenv("S4HC_TENANT_SHARED_ABAP_WRITES", "true")
    fake = FakeADT()
    monkeypatch.setattr(requests.Session, "request", lambda self, method, url, **kw: fake.request(self, method, url, **kw))
    monkeypatch.setattr(sap_auth, "destination_service", lambda: FakeDestinations())
    dependencies._cached.clear()
    yield fake
    connector._signin.cache_clear()


@contextlib.contextmanager
def as_person(tenant_name, email="pat@example.com"):
    t = tenants.configured()[tenant_name]
    a, b, c = tenants.CURRENT.set(t), tenants.PERSON.set(email), tenants.PERSON_TOKEN.set(kit.token(email))
    try:
        yield
    finally:
        tenants.CURRENT.reset(a)
        tenants.PERSON.reset(b)
        tenants.PERSON_TOKEN.reset(c)


SRC = "CLASS zcl_sales DEFINITION PUBLIC.\nENDCLASS.\nCLASS zcl_sales IMPLEMENTATION.\nENDCLASS."


def test_a_change_locks_saves_unlocks_and_activates(adt):
    with as_person("dev"):
        out = abap_write.update_source(kit.signed_in(), "CLAS", "zcl_sales", SRC)
    steps = [(c["method"], c["path"].replace("/sap/bc/adt", ""), c["params"].get("_action")) for c in adt.calls]
    assert steps == [("GET", "/discovery", None), ("POST", "/oo/classes/zcl_sales/source/main", "LOCK"),
                     ("PUT", "/oo/classes/zcl_sales/source/main", None),
                     ("POST", "/oo/classes/zcl_sales/source/main", "UNLOCK"), ("POST", "/activation", None)]
    put = adt.calls[2]
    assert put["params"] == {"lockHandle": "H123", "corrNr": "S4HK900001"}  # the lock's own transport
    assert put["data"] == SRC.encode() and put["headers"]["Content-Type"].startswith("text/plain")
    assert all(c["headers"]["X-sap-adt-sessiontype"] == "stateful" for c in adt.calls)
    assert b'adtcore:uri="/sap/bc/adt/oo/classes/zcl_sales"' in adt.calls[-1]["data"]
    assert out["saved"] and out["unlocked"] and out["transport"] == "S4HK900001" and out["activation"]["activated"]
    assert not adt.locked


def test_activation_errors_come_back_with_lines(adt):
    adt.activation = ACTIVATION_ERR
    with as_person("dev"):
        out = abap_write.update_source(kit.signed_in(), "CLAS", "ZCL_SALES", SRC)
    assert out["activation"] == {"activated": False, "errors": [{"text": '"LV_X" is unknown.', "line": 12}],
                                 "warnings": [{"text": "Unused variable."}]}
    assert "inactive" in out["next"]


def test_a_failed_save_still_unlocks(adt):
    adt.put_status = 400
    with as_person("dev"), pytest.raises(S4HCError, match="SAP_REFUSED") as exc:
        abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.")
    assert "Syntax problem" in str(exc.value)
    assert adt.calls[-1]["params"].get("_action") == "UNLOCK" and not adt.locked


def test_someone_elses_lock_changes_nothing(adt):
    adt.lock_status = 403
    with as_person("dev"), pytest.raises(S4HCError, match="SAP_REFUSED") as exc:
        abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.")
    assert "OTHERDEV" in str(exc.value)
    assert not any(c["method"] == "PUT" for c in adt.calls)


def test_another_transport_than_the_locks_changes_nothing(adt):
    with as_person("dev"), pytest.raises(S4HCError, match="INVALID_SCOPE") as exc:
        abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.", transport="s4hk900999")
    assert "S4HK900001" in str(exc.value)
    assert not any(c["method"] == "PUT" for c in adt.calls) and not adt.locked


def test_activate_alone(adt):
    with as_person("dev"):
        out = abap_write.activate_objects(kit.signed_in(), "FUNC", "Z_FM", function_group="ZFG")
    assert out["activated"] and b"/sap/bc/adt/functions/groups/zfg/fmodules/z_fm" in adt.calls[-1]["data"]


@pytest.mark.parametrize("client", ["qas", "shared"])
def test_only_dev_clients_and_only_as_the_developer(adt, client):
    with as_person(client), pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):
        abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.")
    assert adt.calls == []


def test_off_on_the_server_means_off(adt, monkeypatch):
    monkeypatch.delenv("S4HC_ABAP_WRITES")
    with as_person("dev"), pytest.raises(S4HCError, match="DISABLED"):
        abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.")
    assert adt.calls == []


@pytest.mark.parametrize("kw", [
    {"source": ""}, {"source": "x" * (abap_write.MAX_SOURCE_BYTES + 1)}, {"transport": "S4HK90; DROP"},
    {"name": "../users"}, {"object_type": "XYZ"}, {"include": "definitions"},
])
def test_bad_input_changes_nothing(adt, kw):
    args = {"object_type": "PROG", "name": "ZPROG", "source": "REPORT zprog.", **kw}
    with as_person("dev"), pytest.raises(S4HCError, match="INVALID_SCOPE"):
        abap_write.update_source(kit.signed_in(), **args)
    assert adt.calls == []


def test_registered_only_when_switched_on():
    mcp = FastMCP("t")
    abap_write.register(mcp)
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert set(tools) == {"abap_update_source", "abap_activate"}
    assert tools["abap_update_source"].annotations.destructive_hint is True
    import server
    assert "abap_update_source" not in {t.name for t in asyncio.run(server.mcp.list_tools())}  # default: finance


def test_source_is_never_in_the_audit_line(caplog):
    from test_tenants import run_middleware

    secret_source = "REPORT zprog. \" " + secrets.token_hex(8)
    with caplog.at_level(logging.INFO, logger="s4hc-mcp.audit"):
        run_middleware(kit.signed_in(), "abap_update_source",
                       {"tenant": "dev", "object_type": "PROG", "name": "ZPROG", "source": secret_source,
                        "transport": "S4HK900001"}, lambda c: "ok")
    line = next(r.getMessage() for r in caplog.records if "AUDIT" in r.getMessage())
    assert "ZPROG" in line and "S4HK900001" in line and secret_source not in line


def test_a_failed_save_and_unlock_says_so(adt, monkeypatch):
    adt.put_status = 400
    real = adt.request

    def no_unlock(session, method, url, params=None, **kw):
        if (params or {}).get("_action") == "UNLOCK":
            return FakeResp(500, text="")
        return real(session, method, url, params=params, **kw)
    monkeypatch.setattr(requests.Session, "request", lambda self, method, url, **kw: no_unlock(self, method, url, **kw))
    with as_person("dev"), pytest.raises(S4HCError, match="SAP_REFUSED") as exc:
        abap_write.update_source(kit.signed_in(), "PROG", "ZPROG", "REPORT zprog.")
    assert "SM12" in str(exc.value) and str(exc.value).count("[SAP_REFUSED]") == 1


def test_off_the_connector_no_shared_user_ever_writes(adt, monkeypatch):
    """A plain HTTP or stdio server with a communication user, with or without a chosen client."""
    monkeypatch.delenv("S4HC_SIGNIN_INSTANCE", raising=False)
    monkeypatch.setenv("S4HC_BASE_URL", "https://my300001-api.s4hana.cloud.sap")
    monkeypatch.setenv("S4HC_USER", "COMM_USER")
    monkeypatch.setenv("S4HC_PASSWORD", secrets.token_hex(8))
    dependencies._cached.clear()
    with pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):  # no client chosen
        abap_write.update_source(None, "PROG", "ZPROG", "REPORT zprog.")
    t = tenants.configured()["shared"]
    tok = tenants.CURRENT.set(t)
    try:
        with pytest.raises(S4HCError, match="UNAUTHORIZED_SCOPE"):  # writes on, but a shared destination
            abap_write.activate_objects(None, "PROG", "ZPROG")
    finally:
        tenants.CURRENT.reset(tok)
    assert adt.calls == []

"""ABAP analysis tools over ADT, ported from DevGenie: where-used, syntax check, ATC, ABAP Unit, inactive
objects, system components, DDIC metadata (domains, data elements, message classes, text elements, service
bindings, enhancement implementations) and transport requests.

Apart from ABAP Unit they change nothing in SAP, so they need only the read gate of tools/abap.py (the developer's own SAP user, or a
client's opted-in shared reads). Some are POSTs (syntax check, ATC and unit test runs, where-used): those go
through one stateful ADT session with a CSRF token, like the write tools, but nothing is locked or saved. A
syntax check of new source sends it for checking only. ABAP Unit runs the tests' code, which may have side
effects, so it takes the write tools' gates (S4HC_ABAP_WRITES, the client's ABAP_WRITES, the person's own user).

Request shapes follow SAP's ADT REST API as the open-source abap-adt-api client uses it.
"""

from __future__ import annotations

import base64
import html
import re
from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from ..client import S4HCError
from ..tenants import TenantArg
from . import abap
from .abap_write import _AdtSession, _check_writes_allowed, _object, _writer_client, MAX_SOURCE_BYTES

MAX_ITEMS = 500
_ELEMENT = re.compile(r"<([A-Za-z][\w.-]*:)?([A-Za-z][\w.-]*)\b([^<>]*?)(/?)>")
_ANY_ATTR = re.compile(r'([A-Za-z][\w.-]*:)?([A-Za-z][\w.-]*)="([^"]*)"')
_POS = re.compile(r"#start=(\d+),(\d+)")
_TRANSPORT = re.compile(r"^[A-Z0-9]{3}K\d{6}$")
_SAP_USER = re.compile(r"^[A-Z0-9_.@/-]{1,40}$")
_VARIANT = re.compile(r"^[A-Z0-9_/]{1,30}$")

# Objects without source: object type -> its ADT path (name filled in), for metadata and where-used.
META_PATHS = {
    "DOMA": "/ddic/domains/{name}",
    "DTEL": "/ddic/dataelements/{name}",
    "MSAG": "/messageclass/{name}",
    "SRVB": "/businessservices/bindings/{name}",
    "ENHO": "/enhancements/enhoxhb/{name}",
    "DEVC": "/packages/{name}",
}
META_TYPES = (*META_PATHS, "TEXT")
TEXT_PARTS = ("symbols", "selections", "headings")


def _attrs(raw: str) -> dict[str, str]:
    return {k: html.unescape(v) for _, k, v in _ANY_ATTR.findall(raw or "")}


def _elements(xml: str, local: str) -> list[dict[str, str]]:
    """Attributes (namespace prefixes dropped) of every element named `local`, in order."""
    return [_attrs(m.group(3)) for m in _ELEMENT.finditer(xml or "") if m.group(2) == local][:MAX_ITEMS]


def _line(uri: str) -> dict[str, int]:
    m = _POS.search(html.unescape(uri or ""))
    return {"line": int(m.group(1)), "column": int(m.group(2))} if m else {}


def _uri(object_type: str, name: str, function_group: str | None = None) -> tuple[str, str]:
    """(object URI under /sap/bc/adt, name), for source objects and the metadata types."""
    kind = str(object_type or "").strip().upper()
    if kind in META_PATHS:
        n = abap._name(name, "name")
        return abap.ADT + META_PATHS[kind].format(name=abap._seg(n)), n
    obj, _, n = _object(kind, name, function_group, None)
    return obj, n


def _session(ctx: Context | None) -> _AdtSession:
    s = _AdtSession(abap._developer_client(ctx))
    s.action = "check"
    s.open()
    return s


def _refs_xml(uris: list[str]) -> str:
    return ('<adtcore:objectReferences>' + "".join(
        f'<adtcore:objectReference adtcore:uri="{html.escape(u, quote=True)}"/>' for u in uris)
        + '</adtcore:objectReferences>')


# ------------------------------------------------------------------ where-used

def where_used(ctx, object_type: str, name: str, function_group: str | None = None) -> dict[str, Any]:
    uri, n = _uri(object_type, name, function_group)
    body = ('<?xml version="1.0" encoding="ASCII"?><usagereferences:usageReferenceRequest '
            'xmlns:usagereferences="http://www.sap.com/adt/ris/usageReferences">'
            '<usagereferences:affectedObjects/></usagereferences:usageReferenceRequest>')
    r = _session(ctx)._send("POST", abap.ADT + "/repository/informationsystem/usageReferences", params={"uri": uri},
                            data=body.encode(), headers={"Content-Type": "application/*", "Accept": "application/*"})
    out, xml = [], r.text or ""
    for block in re.findall(r"<[\w]*:?referencedObject\b(.*?)</[\w]*:?referencedObject>", xml, re.DOTALL):
        head = _attrs(block.split(">", 1)[0])
        obj = (_elements(block, "adtObject") or [{}])[0]
        pkg = (_elements(block, "packageRef") or [{}])[0]
        out.append({"name": obj.get("name", ""), "type": obj.get("type", ""), "package": pkg.get("name", ""),
                    "description": obj.get("description", ""), "uri": head.get("uri", obj.get("uri", "")),
                    "is_result": head.get("isResult", "") == "true"})
    hits = [o for o in out if o.pop("is_result")] or out
    return {"object_type": str(object_type).upper(), "name": n, "count": len(hits), "used_by": hits[:MAX_ITEMS],
            "data_notice": abap.DATA_NOTICE}


# ------------------------------------------------------------------ checks

def syntax_check(ctx, object_type: str, name: str, source: str | None = None, function_group: str | None = None,
                 include: str | None = None) -> dict[str, Any]:
    obj, src, n = _object(object_type, name, function_group, include)
    artifacts = ""
    if source is not None:
        if not isinstance(source, str) or len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
            raise S4HCError(f"source must be text of at most {MAX_SOURCE_BYTES} bytes", "INVALID_SCOPE")
        artifacts = ('<chkrun:artifacts><chkrun:artifact chkrun:contentType="text/plain; charset=utf-8" '
                     f'chkrun:uri="{html.escape(src, quote=True)}"><chkrun:content>'
                     f'{base64.b64encode(source.encode("utf-8")).decode()}</chkrun:content></chkrun:artifact>'
                     '</chkrun:artifacts>')
    body = ('<?xml version="1.0" encoding="UTF-8"?><chkrun:checkObjectList xmlns:chkrun="http://www.sap.com/adt/checkrun" '
            'xmlns:adtcore="http://www.sap.com/adt/core"><chkrun:checkObject '
            f'adtcore:uri="{html.escape(obj, quote=True)}" chkrun:version="{"inactive" if source is not None else "active"}">'
            f'{artifacts}</chkrun:checkObject></chkrun:checkObjectList>')
    r = _session(ctx)._send("POST", abap.ADT + "/checkruns", params={"reporters": "abapCheckRun"}, data=body.encode(),
                            headers={"Content-Type": "application/vnd.sap.adt.checkobjects+xml",
                                     "Accept": "application/vnd.sap.adt.checkmessages+xml"})
    errors, warnings = [], []
    for m in _elements(r.text, "checkMessage"):
        entry = {"text": m.get("shortText", "") or "(SAP sent no text)", **_line(m.get("uri", ""))}
        (errors if m.get("type", "").upper() in ("E", "A") else warnings).append(entry)
    return {"object_type": str(object_type).upper(), "name": n, "checked": "the source sent" if source is not None
            else "the saved source", "ok": not errors, "errors": errors, "warnings": warnings}


def run_atc(ctx, object_type: str, name: str, function_group: str | None = None, check_variant: str = "DEFAULT",
            max_findings: int = 100) -> dict[str, Any]:
    uri, n = _uri(object_type, name, function_group)
    variant = str(check_variant or "DEFAULT").strip().upper()
    if not _VARIANT.match(variant):
        raise S4HCError(f"check_variant {check_variant!r} is not an ATC check variant name", "INVALID_SCOPE")
    limit = max(1, min(int(max_findings), MAX_ITEMS))
    s = _session(ctx)
    worklist = (s._send("POST", abap.ADT + "/atc/worklists", params={"checkVariant": variant},
                        headers={"Accept": "text/plain"}).text or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", worklist):
        raise S4HCError("SAP gave no ATC worklist for that check variant", "SAP_REFUSED")
    body = ('<?xml version="1.0" encoding="UTF-8"?><atc:run maximumVerdicts="' + str(limit)
            + '" xmlns:atc="http://www.sap.com/adt/atc"><objectSets xmlns:adtcore="http://www.sap.com/adt/core">'
            '<objectSet kind="inclusive">' + _refs_xml([uri]) + '</objectSet></objectSets></atc:run>')
    s._send("POST", abap.ADT + "/atc/runs", params={"worklistId": worklist}, data=body.encode(),
            headers={"Content-Type": "application/xml", "Accept": "application/xml"})
    r = s._send("GET", abap.ADT + f"/atc/worklists/{worklist}", params={"includeExemptedFindings": "false"},
                headers={"Accept": "application/atc.worklist.v1+xml"})
    findings = [{"priority": f.get("priority", ""), "check": f.get("checkTitle", ""),
                 "message": f.get("messageTitle", ""), **_line(f.get("location", "")), "uri": f.get("uri", "")}
                for f in _elements(r.text, "finding")]
    return {"object_type": str(object_type).upper(), "name": n, "check_variant": variant,
            "count": len(findings), "findings": findings[:limit], "data_notice": abap.DATA_NOTICE}


def run_unit_tests(ctx, object_type: str, name: str) -> dict[str, Any]:
    kind = str(object_type or "").strip().upper()
    if kind not in ("CLAS", "PROG", "FUGR", "DEVC"):
        raise S4HCError("ABAP Unit runs for CLAS, PROG, FUGR or DEVC (a whole package)", "INVALID_SCOPE")
    uri, n = _uri(kind, name)
    # ABAP Unit runs the tests' code (they may commit, call other systems): DEV clients and the person only.
    _check_writes_allowed()
    session = _AdtSession(_writer_client(ctx))
    session.action = "check"
    session.open()
    body = ('<?xml version="1.0" encoding="UTF-8"?><aunit:runConfiguration xmlns:aunit="http://www.sap.com/adt/aunit">'
            '<external><coverage active="false"/></external><options><uriType value="semantic"/>'
            '<testDeterminationStrategy sameProgram="true" assignedTests="false" appendAssignedTestsPreview="true"/>'
            '<testRiskLevels harmless="true" dangerous="true" critical="true"/>'
            '<testDurations short="true" medium="true" long="true"/><withNavigationUri enabled="true"/></options>'
            '<adtcore:objectSets xmlns:adtcore="http://www.sap.com/adt/core"><objectSet kind="inclusive">'
            + _refs_xml([uri]) + '</objectSet></adtcore:objectSets></aunit:runConfiguration>')
    r = session._send("POST", abap.ADT + "/abapunit/testruns", data=body.encode(),
                            headers={"Content-Type": "application/*", "Accept": "application/*"})
    classes, failed = [], 0
    for cblock in re.findall(r"<testClass\b(.*?)</testClass>", r.text or "", re.DOTALL):
        cattr = _attrs(cblock.split(">", 1)[0])
        methods = []
        for m in re.finditer(r"<testMethod\b([^>]*?)(?:/>|>(.*?)</testMethod>)", cblock, re.DOTALL):
            mattr, mblock = _attrs(m.group(1)), m.group(2) or ""
            alerts = [{"kind": a.get("kind", ""), "severity": a.get("severity", ""),
                       "title": " ".join(html.unescape(t) for t in re.findall(r"<title>([^<]*)</title>", ab)),
                       "details": [d.get("text", "") for d in _elements(ab, "detail")][:10]}
                      for a, ab in ((_attrs(x.split(">", 1)[0]), x)
                                    for x in re.findall(r"<alert\b(.*?)</alert>", mblock, re.DOTALL))]
            failed += bool(alerts)
            methods.append({"method": mattr.get("name", ""), "seconds": mattr.get("executionTime", ""),
                            "passed": not alerts, "alerts": alerts})
        classes.append({"class": cattr.get("name", ""), "methods": methods})
    total = sum(len(c["methods"]) for c in classes)
    return {"object_type": kind, "name": n, "tests": total, "failed": failed, "passed": total - failed,
            "classes": classes, "data_notice": abap.DATA_NOTICE}


# ------------------------------------------------------------------ status and metadata

def inactive_objects(ctx) -> dict[str, Any]:
    xml = abap._get(ctx, "/activation/inactiveobjects", accept="application/vnd.sap.adt.inactivectsobjects.v1+xml, "
                    "application/xml")
    refs = [{"name": r.get("name", ""), "type": r.get("type", ""), "uri": r.get("uri", "")}
            for r in _elements(xml, "ref") + _elements(xml, "objectReference") if r.get("name")]
    return {"count": len(refs), "inactive": refs[:MAX_ITEMS], "data_notice": abap.DATA_NOTICE}


def system_info(ctx) -> dict[str, Any]:
    xml = abap._get(ctx, "/system/components", accept="application/atom+xml;type=feed")
    comps = [{"component": html.unescape(i), "release": html.unescape(t)}
             for i, t in re.findall(r"<atom:id>([^<]*)</atom:id>\s*<atom:title>([^<]*)</atom:title>", xml)]
    return {"count": len(comps), "components": comps[:MAX_ITEMS]}


def get_metadata(ctx, object_type: str, name: str) -> dict[str, Any]:
    kind = str(object_type or "").strip().upper()
    n = abap._name(name, "name")
    if kind == "TEXT":  # a program's text elements
        parts = {p: abap._get(ctx, f"/textelements/programs/{abap._seg(n)}/source/{p}") for p in TEXT_PARTS}
        return {"object_type": kind, "name": n, **parts, "data_notice": abap.DATA_NOTICE}
    if kind not in META_PATHS or kind == "DEVC":
        raise S4HCError(f"object_type {object_type!r}: use one of {', '.join(t for t in META_TYPES if t != 'DEVC')} "
                        "(tables and structures: abap_get_source; packages: abap_get_package)", "INVALID_SCOPE")
    xml = abap._get(ctx, META_PATHS[kind].format(name=abap._seg(n)), accept="application/*")
    elements = []
    for m in _ELEMENT.finditer(xml):
        a = _attrs(m.group(3))
        if a:
            elements.append({"element": m.group(2), **a})
    texts = [html.unescape(t).strip() for t in re.findall(r">([^<>]+)</", xml) if t.strip()]
    return {"object_type": kind, "name": n, "elements": elements[:MAX_ITEMS], "texts": texts[:MAX_ITEMS],
            "data_notice": abap.DATA_NOTICE}


def list_transports(ctx, user: str | None = None, status: str = "D") -> dict[str, Any]:
    st = str(status or "D").strip().upper()
    if st not in ("D", "R"):
        raise S4HCError("status is D (modifiable) or R (released)", "INVALID_SCOPE")
    params = {"targets": "true", "requestStatus": st}
    if user:
        u = str(user).strip().upper()
        if not _SAP_USER.match(u):
            raise S4HCError(f"user {user!r} is not an SAP user name", "INVALID_SCOPE")
        params["user"] = u
    xml = abap._get(ctx, "/cts/transportrequests", params,
                    accept="application/vnd.sap.adt.transportorganizertree.v1+xml")
    reqs = [{"number": r.get("number", ""), "description": r.get("desc", ""), "owner": r.get("owner", ""),
             "status": r.get("status_text", r.get("status", "")), "target": r.get("target", "")}
            for r in _elements(xml, "request")]
    return {"count": len(reqs), "transports": reqs[:MAX_ITEMS], "data_notice": abap.DATA_NOTICE}


def get_transport(ctx, number: str) -> dict[str, Any]:
    nr = str(number or "").strip().upper()
    if not _TRANSPORT.match(nr):
        raise S4HCError(f"{number!r} is not a transport request number (e.g. S4HK900123)", "INVALID_SCOPE")
    xml = abap._get(ctx, f"/cts/transportrequests/{nr}", accept="application/vnd.sap.adt.transportorganizer.v1+xml")
    req = (_elements(xml, "request") or [{}])[0]
    tasks = [{"number": t.get("number", ""), "owner": t.get("owner", ""), "description": t.get("desc", ""),
              "status": t.get("status_text", t.get("status", ""))} for t in _elements(xml, "task")]
    objects = [{"pgmid": o.get("pgmid", ""), "type": o.get("type", ""), "name": o.get("name", "")}
               for o in _elements(xml, "abap_object")]
    return {"number": nr, "description": req.get("desc", ""), "owner": req.get("owner", ""),
            "status": req.get("status_text", req.get("status", "")), "target": req.get("target", ""),
            "tasks": tasks, "objects": objects[:MAX_ITEMS], "data_notice": abap.DATA_NOTICE}


# ------------------------------------------------------------------ tools

AnyType = Annotated[str, Field(description="Object type: " + ", ".join((*abap.OBJECT_TYPES, *META_PATHS)))]
Name = Annotated[str, Field(description="The object's name")]
Group = Annotated[str | None, Field(description="For FUNC: its function group")]


def register(mcp: FastMCP) -> None:
    read = {"readOnlyHint": True}

    @mcp.tool(annotations=read)
    def abap_where_used(object_type: AnyType, name: Name, function_group: Group = None, tenant: TenantArg = None,
                        ctx: Context = None) -> dict[str, Any]:
        """Where an ABAP object is used (where-used list): the objects that reference it, with type and package."""
        return where_used(ctx, object_type, name, function_group)

    @mcp.tool(annotations=read)
    def abap_syntax_check(
        object_type: abap.ObjectType, name: Name,
        source: Annotated[str | None, Field(description="Source to check instead of the saved one (nothing is "
                                            "saved)")] = None,
        function_group: Group = None,
        include: Annotated[str | None, Field(description="For CLAS only: " + ", ".join(abap.CLASS_INCLUDES))] = None,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Check ABAP syntax of an object's saved source, or of new source before saving it. Errors and warnings
        with line numbers. Nothing is changed."""
        return syntax_check(ctx, object_type, name, source, function_group, include)

    @mcp.tool(annotations=read)
    def abap_run_atc(
        object_type: AnyType, name: Name, function_group: Group = None,
        check_variant: Annotated[str, Field(description="ATC check variant (default DEFAULT)")] = "DEFAULT",
        max_findings: Annotated[int, Field(description="1-500", ge=1, le=MAX_ITEMS)] = 100,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Run ABAP Test Cockpit (ATC) checks on an object or package (DEVC) and return the findings with
        priority, check, message and line."""
        return run_atc(ctx, object_type, name, function_group, check_variant, max_findings)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False})
    def abap_run_unit_tests(
        object_type: Annotated[str, Field(description="CLAS, PROG, FUGR or DEVC (every test in a package)")],
        name: Name, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Run ABAP Unit tests of a class, program, function group or package on a DEV system, as your own SAP
        user, and return passes and failures with their messages. Tests run code: only where ABAP changes are on."""
        return run_unit_tests(ctx, object_type, name)

    @mcp.tool(annotations=read)
    def abap_inactive_objects(tenant: TenantArg = None, ctx: Context = None) -> dict[str, Any]:
        """List your inactive (saved but not activated) ABAP objects on the system."""
        return inactive_objects(ctx)

    @mcp.tool(annotations=read)
    def abap_system_info(tenant: TenantArg = None, ctx: Context = None) -> dict[str, Any]:
        """The system's software components and their releases (SAP_BASIS, S4CORE, ...)."""
        return system_info(ctx)

    @mcp.tool(annotations=read)
    def abap_get_metadata(
        object_type: Annotated[str, Field(description="DOMA domain, DTEL data element, MSAG message class, TEXT a "
                                          "program's text elements, SRVB service binding, ENHO enhancement "
                                          "implementation")],
        name: Name, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Read an ABAP object that has no source: a domain (type, length, fixed values), data element, message
        class (messages), a program's text elements, a service binding or an enhancement implementation."""
        return get_metadata(ctx, object_type, name)

    @mcp.tool(annotations=read)
    def abap_list_transports(
        user: Annotated[str | None, Field(description="SAP user whose transports to list (default: yours)")] = None,
        status: Annotated[str, Field(description="D modifiable (default) or R released")] = "D",
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """List transport requests (number, description, owner, status, target)."""
        return list_transports(ctx, user, status)

    @mcp.tool(annotations=read)
    def abap_get_transport(
        number: Annotated[str, Field(description="Transport request number, e.g. S4HK900123")],
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """A transport request's details: description, owner, status, tasks and the objects on it."""
        return get_transport(ctx, number)

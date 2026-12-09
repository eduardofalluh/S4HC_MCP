"""ABAP tools that create and change repository objects and transports over ADT, ported from DevGenie: create an
object (with its first source), replace text in an object's source, create a transport request, release one.

Same gates as tools/abap_write.py, checked on every call: S4HC_ABAP_WRITES on the server, the client's
ABAP_WRITES (DEV systems only), and the person's own SAP identity (USER_DESTINATION or PERSONAL_LOGIN). SAP's own
authorizations decide the rest (S_DEVELOP, S_TRANSPRT, the package). Nothing is ever deleted.

Request shapes follow SAP's ADT REST API as the open-source abap-adt-api client uses it.
"""

from __future__ import annotations

import html
import re
from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from ..client import S4HCError
from ..tenants import TenantArg
from . import abap
from .abap_write import (MAX_SOURCE_BYTES, _AdtSession, _check_writes_allowed, _message, _object, _writer_client,
                         update_source)

_TRANSPORT = re.compile(r"^[A-Z0-9]{3}K\d{6}$")
_PACKAGE = re.compile(r"^(\$[A-Z0-9_]{0,29}|(/[A-Z0-9_]{1,10}/)?[A-Z0-9_]{1,30})$")
MAX_DESCRIPTION = 60

# object type -> (ADT type, collection under /sap/bc/adt, root element, namespace, extra attributes)
CREATABLE = {
    "PROG": ("PROG/P", "/programs/programs", "program:abapProgram",
             'xmlns:program="http://www.sap.com/adt/programs/programs"', ""),
    "INCL": ("PROG/I", "/programs/includes", "include:abapInclude",
             'xmlns:include="http://www.sap.com/adt/programs/includes"', ""),
    "CLAS": ("CLAS/OC", "/oo/classes", "class:abapClass", 'xmlns:class="http://www.sap.com/adt/oo/classes"', ""),
    "INTF": ("INTF/OI", "/oo/interfaces", "intf:abapInterface",
             'xmlns:intf="http://www.sap.com/adt/oo/interfaces"', ""),
    "FUGR": ("FUGR/F", "/functions/groups", "group:abapFunctionGroup",
             'xmlns:group="http://www.sap.com/adt/functions/groups"', ""),
    "DDLS": ("DDLS/DF", "/ddic/ddl/sources", "ddl:ddlSource", 'xmlns:ddl="http://www.sap.com/adt/ddic/ddlsources"', ""),
    "DCLS": ("DCLS/DL", "/acm/dcl/sources", "dcl:dclSource", 'xmlns:dcl="http://www.sap.com/adt/acm/dclsources"', ""),
    "DDLX": ("DDLX/EX", "/ddic/ddlx/sources", "ddlx:ddlxSource",
             'xmlns:ddlx="http://www.sap.com/adt/ddic/ddlxsources"', ""),
    "BDEF": ("BDEF/BDO", "/bo/behaviordefinitions", "blue:blueSource", 'xmlns:blue="http://www.sap.com/wbobj/blue"', ""),
    "SRVD": ("SRVD/SRV", "/ddic/srvd/sources", "srvd:srvdSource",
             'xmlns:srvd="http://www.sap.com/adt/ddic/srvdsources"', 'srvd:srvdSourceType="S"'),
    "TABL": ("TABL/DT", "/ddic/tables", "blue:blueSource", 'xmlns:blue="http://www.sap.com/wbobj/blue"', ""),
    "STRU": ("TABL/DS", "/ddic/structures", "blue:blueSource", 'xmlns:blue="http://www.sap.com/wbobj/blue"', ""),
    "MSAG": ("MSAG/N", "/messageclass", "mc:messageClass", 'xmlns:mc="http://www.sap.com/adt/MessageClass"', ""),
    "DEVC": ("DEVC/K", "/packages", "pak:package", 'xmlns:pak="http://www.sap.com/adt/packages"', ""),
}
CREATE_TYPES = (*CREATABLE, "FUNC")
_HAS_SOURCE = set(abap.SOURCE_PATHS) | {"FUNC"}


def _package(value: str) -> str:
    p = str(value or "").strip().upper()
    if not _PACKAGE.match(p):
        raise S4HCError(f"package {value!r} is not an ABAP package name ($TMP for local objects)", "INVALID_SCOPE")
    return p


def _transport(value: str | None) -> str:
    tr = str(value or "").strip().upper()
    if tr and not _TRANSPORT.match(tr):
        raise S4HCError(f"transport {value!r} is not a transport request number (e.g. S4HK900123)", "INVALID_SCOPE")
    return tr


def _description(value: str) -> str:
    d = " ".join(str(value or "").split())
    if not 0 < len(d) <= MAX_DESCRIPTION:
        raise S4HCError(f"description is required, at most {MAX_DESCRIPTION} characters", "INVALID_SCOPE")
    return d


def create_object(ctx, object_type: str, name: str, package: str, description: str,
                  transport: str | None = None, function_group: str | None = None,
                  source: str | None = None) -> dict[str, Any]:
    _check_writes_allowed()
    kind = str(object_type or "").strip().upper()
    if kind not in CREATE_TYPES:
        raise S4HCError(f"object_type {object_type!r}: use one of {', '.join(CREATE_TYPES)}", "INVALID_SCOPE")
    n = abap._name(name, "name") if kind != "DEVC" else _package(name)
    pkg, desc, tr = _package(package), _description(description), _transport(transport)
    if source is not None:
        if kind not in _HAS_SOURCE or kind == "FUGR":
            raise S4HCError(f"{kind} has no source to send when creating it", "INVALID_SCOPE")
        if not isinstance(source, str) or not source.strip() or len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
            raise S4HCError(f"source must be non-empty text of at most {MAX_SOURCE_BYTES} bytes", "INVALID_SCOPE")
    common = (f'xmlns:adtcore="http://www.sap.com/adt/core" adtcore:description="{html.escape(desc, quote=True)}" '
              f'adtcore:name="{html.escape(n, quote=True)}"')
    if kind == "FUNC":
        if not function_group:
            raise S4HCError("A function module needs function_group (its function group's name)", "INVALID_SCOPE")
        group = abap._name(function_group, "function_group")
        group_uri = f"{abap.ADT}/functions/groups/{abap._seg(group)}"
        path = f"/functions/groups/{abap._seg(group)}/fmodules"
        body = ('<?xml version="1.0" encoding="UTF-8"?><fmodule:abapFunctionModule '
                f'xmlns:fmodule="http://www.sap.com/adt/functions/fmodules" {common} adtcore:type="FUGR/FF">'
                f'<adtcore:containerRef adtcore:name="{html.escape(group, quote=True)}" adtcore:type="FUGR/F" '
                f'adtcore:uri="{html.escape(group_uri, quote=True)}"/></fmodule:abapFunctionModule>')
    else:
        adt_type, path, root, ns, extra = CREATABLE[kind]
        body = (f'<?xml version="1.0" encoding="UTF-8"?><{root} {ns} {common} adtcore:type="{adt_type}" '
                f'adtcore:language="EN" adtcore:masterLanguage="EN" {extra}>'
                f'<adtcore:packageRef adtcore:name="{html.escape(pkg, quote=True)}"/></{root}>')
    session = _AdtSession(_writer_client(ctx))
    session.open()
    session._send("POST", abap.ADT + path, params={"corrNr": tr} if tr else None, data=body.encode("utf-8"),
                  headers={"Content-Type": "application/*", "Accept": "application/*"})
    out: dict[str, Any] = {"object_type": kind, "name": n, "package": pkg, "created": True,
                           "transport": tr or None}
    if source is not None:
        out["source"] = update_source(ctx, kind, n, source, function_group=function_group, transport=tr or None)
    else:
        out["next"] = ("Created with SAP's default content. Send its source with abap_update_source, then it is "
                       "activated." if kind in _HAS_SOURCE and kind != "FUGR" else "Created.")
    return out


def edit_source(ctx, object_type: str, name: str, old_text: str, new_text: str, replace_all: bool = False,
                function_group: str | None = None, include: str | None = None, transport: str | None = None,
                activate: bool = True) -> dict[str, Any]:
    """Replace exact text in an object's current source, then save it as abap_update_source does."""
    _check_writes_allowed()
    _, src, n = _object(object_type, name, function_group, include)
    if not isinstance(old_text, str) or not old_text or not isinstance(new_text, str) or old_text == new_text:
        raise S4HCError("old_text must be non-empty text and differ from new_text", "INVALID_SCOPE")
    current = _writer_client(ctx).get_text(src, accept="text/plain")
    count = current.count(old_text)
    if count == 0:
        raise S4HCError(f"old_text is not in {n}'s source: nothing was changed. Read it again with abap_get_source.",
                        "INVALID_SCOPE")
    if count > 1 and not replace_all:
        lines = sorted({current[:m.start()].count("\n") + 1 for m in re.finditer(re.escape(old_text), current)})
        raise S4HCError(f"old_text is in {n}'s source {count} times (lines {', '.join(map(str, lines[:20]))}): add "
                        "surrounding lines to make it unique, or set replace_all. Nothing was changed.",
                        "INVALID_SCOPE")
    updated = current.replace(old_text, new_text) if replace_all else current.replace(old_text, new_text, 1)
    out = update_source(ctx, object_type, n, updated, function_group, include, transport, activate)
    return {**out, "replaced": count if replace_all else 1}


def create_transport(ctx, package: str, description: str, object_type: str | None = None,
                     name: str | None = None) -> dict[str, Any]:
    _check_writes_allowed()
    pkg, desc = _package(package), _description(description)
    if pkg.startswith("$"):
        raise S4HCError(f"{pkg} is a local package: its objects need no transport", "INVALID_SCOPE")
    ref = _object(object_type, name, None, None)[0] if object_type and name else f"{abap.ADT}/packages/{abap._seg(pkg)}"
    body = ('<?xml version="1.0" encoding="ASCII"?><asx:abap xmlns:asx="http://www.sap.com/abapxml" version="1.0">'
            f'<asx:values><DATA><OPERATION>I</OPERATION><DEVCLASS>{html.escape(pkg)}</DEVCLASS>'
            f'<REQUEST_TEXT>{html.escape(desc)}</REQUEST_TEXT><REF>{html.escape(ref)}</REF></DATA></asx:values>'
            '</asx:abap>')
    session = _AdtSession(_writer_client(ctx))
    session.open()
    r = session._send("POST", abap.ADT + "/cts/transports", data=body.encode("ascii", "xmlcharrefreplace"),
                      headers={"Content-Type": "application/vnd.sap.as+xml; charset=UTF-8; "
                               "dataname=com.sap.adt.CreateCorrectionRequest", "Accept": "text/plain"})
    m = re.search(r"([A-Z0-9]{3}K\d{6})\s*$", (r.text or "").strip())
    if not m:
        raise S4HCError(f"SAP created no transport request: {_message(r.text)}", "SAP_REFUSED")
    return {"transport": m.group(1), "package": pkg, "description": desc}


def release_transport(ctx, number: str) -> dict[str, Any]:
    _check_writes_allowed()
    nr = _transport(number)
    if not nr:
        raise S4HCError("number is required (e.g. S4HK900123)", "INVALID_SCOPE")
    session = _AdtSession(_writer_client(ctx))
    session.open()
    r = session._send("POST", abap.ADT + f"/cts/transportrequests/{nr}/newreleasejobs",
                      headers={"Accept": "application/*"})
    xml = r.text or ""
    messages = [{"type": t, "text": html.unescape(x)} for t, x in
                re.findall(r'type="([A-Z])"[^>]*?shortText="([^"]*)"', xml)][:100]
    status = re.search(r'status="([^"]*)"', xml)
    failed = any(m["type"] in ("E", "A") for m in messages) or (status and status.group(1).lower() in ("abortrelapifail",
                                                                                                     "error"))
    return {"transport": nr, "released": not failed, "status": status.group(1) if status else "",
            "messages": messages}


# ------------------------------------------------------------------ tools

Transport = Annotated[str | None, Field(description="Transport request for a transportable package, e.g. "
                                        "S4HK900123 (none for $TMP)")]


def register(mcp: FastMCP) -> None:
    change = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False}

    @mcp.tool(annotations=change)
    def abap_create_object(
        object_type: Annotated[str, Field(description="One of " + ", ".join(CREATE_TYPES) + " (PROG program, INCL "
                                          "include, CLAS class, INTF interface, FUGR function group, FUNC function "
                                          "module, DDLS CDS view, DCLS access control, DDLX metadata extension, "
                                          "BDEF behavior definition, SRVD service definition, TABL table, STRU "
                                          "structure, MSAG message class, DEVC package)")],
        name: Annotated[str, Field(description="The new object's name (Z or Y namespace)")],
        package: Annotated[str, Field(description="Package to create it in ($TMP for a local object)")],
        description: Annotated[str, Field(description=f"Short description, at most {MAX_DESCRIPTION} characters")],
        transport: Transport = None,
        function_group: Annotated[str | None, Field(description="For FUNC: its function group")] = None,
        source: Annotated[str | None, Field(description="Optional first source: saved and activated right after "
                                            "creating")] = None,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Create a new ABAP object on a DEV system as your own SAP user, optionally with its first source (then
        saved and activated). Confirm the name, package and transport with the user before calling."""
        return create_object(ctx, object_type, name, package, description, transport, function_group, source)

    @mcp.tool(annotations={**change, "destructiveHint": True})
    def abap_edit_source(
        object_type: abap.ObjectType,
        name: Annotated[str, Field(description="The object's name")],
        old_text: Annotated[str, Field(description="Exact text to replace, as it is in the current source; include "
                                       "surrounding lines to make it unique")],
        new_text: Annotated[str, Field(description="The text to put in its place")],
        replace_all: Annotated[bool, Field(description="Replace every occurrence (default: exactly one)")] = False,
        function_group: Annotated[str | None, Field(description="For FUNC: its function group")] = None,
        include: Annotated[str | None, Field(description="For CLAS only: " + ", ".join(abap.CLASS_INCLUDES))] = None,
        transport: Transport = None,
        activate: Annotated[bool, Field(description="Activate after saving (default true)")] = True,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Change part of an ABAP object's source: replace exact text, then save (and activate) as your own SAP
        user. Smaller than sending the whole source. Confirm with the user before calling."""
        return edit_source(ctx, object_type, name, old_text, new_text, replace_all, function_group, include,
                           transport, activate)

    @mcp.tool(annotations=change)
    def abap_create_transport(
        package: Annotated[str, Field(description="The transportable package the changes are in")],
        description: Annotated[str, Field(description=f"The request's text, at most {MAX_DESCRIPTION} characters")],
        object_type: Annotated[str | None, Field(description="Optional: the first object to record on it")] = None,
        name: Annotated[str | None, Field(description="Optional: that object's name")] = None,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Create a workbench transport request as your own SAP user and return its number."""
        return create_transport(ctx, package, description, object_type, name)

    @mcp.tool(annotations={**change, "destructiveHint": True})
    def abap_release_transport(
        number: Annotated[str, Field(description="Transport request number, e.g. S4HK900123")],
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Release a transport request (its changes move on toward the next system). This can't be undone: always
        ask the user to confirm the exact number first. SAP's own checks and authorizations apply."""
        return release_transport(ctx, number)

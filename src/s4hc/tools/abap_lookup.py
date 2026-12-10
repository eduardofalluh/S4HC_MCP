"""The last of DevGenie's ADT read tools: an object's dependencies (and whether it relates to another), a
transaction's details, and what a dictionary type resolves to.

They change nothing, so they take only the read gate of tools/abap.py. A CDS view's data sources and
associations come from its own source; other objects from ADT's object-relations network. A transaction's
program comes from table TSTC, and only on clients whose admins switched data preview on, as the person.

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
from . import abap, abap_data
from .abap_analysis import MAX_ITEMS, _attrs, _elements, _session, _uri

_TCODE = re.compile(r"^[A-Z0-9_/]{1,20}$")
_CDS_NAME = r"(/[A-Za-z0-9_]{1,10}/)?[A-Za-z0-9_]{1,40}"
_SOURCE = re.compile(rf"\b(?:from|join|projection\s+on)\s+({_CDS_NAME})", re.IGNORECASE)
_ASSOC = re.compile(rf"\b(?:association|composition)\b(?:\s*\[[^\]]*\])?\s+(?:to|of)\s+(?:parent\s+)?({_CDS_NAME})",
                    re.IGNORECASE)
_ENTRY = re.compile(r'<[\w]*:?(?:entry|property)\b[^>]*?\bkey="([^"]*)"[^>]*>([^<]*)<', re.DOTALL)
_CLEAN = re.compile(r"//[^\n]*|/\*.*?\*/|'(?:[^']|'')*'", re.DOTALL)
ADT_TYPES = {"CLAS": "CLAS/OC", "INTF": "INTF/OI", "PROG": "PROG/P", "INCL": "PROG/I", "FUGR": "FUGR/F",
             "BDEF": "BDEF/BDO", "SRVD": "SRVD/SRV", "DDLX": "DDLX/EX", "DCLS": "DCLS/DL", "TABL": "TABL/DT",
             "STRU": "TABL/DS", "FUNC": "FUGR/FF", "DOMA": "DOMA/DD", "DTEL": "DTEL/DE", "MSAG": "MSAG/N",
             "SRVB": "SRVB/SVB", "ENHO": "ENHO/XHB", "DEVC": "DEVC/K", "DDLS": "DDLS/DF"}


def _cds_dependencies(ctx, n: str) -> dict[str, list[str]]:
    src = _CLEAN.sub(" ", abap._get(ctx, abap.SOURCE_PATHS["DDLS"].format(name=abap._seg(n))))

    def names(pattern):
        out = []
        for m in pattern.finditer(src):
            v = m.group(1).upper()
            if v != n and v not in out:
                out.append(v)
        return out[:MAX_ITEMS]

    assocs = names(_ASSOC)
    return {"data_sources": [d for d in names(_SOURCE) if d not in assocs], "associations": assocs}


def _network(ctx, uri: str, n: str, adt_type: str) -> list[dict[str, str]]:
    body = ('<?xml version="1.0" encoding="UTF-8"?><oro:request xmlns:oro="http://www.sap.com/adt/objectrelations" '
            f'xmlns:adtcore="http://www.sap.com/adt/core"><oro:reference adtcore:uri="{html.escape(uri, quote=True)}" '
            f'adtcore:type="{html.escape(adt_type, quote=True)}" adtcore:name="{html.escape(n, quote=True)}"/>'
            "<oro:desiredContexts/></oro:request>")
    xml = _session(ctx)._send(
        "POST", abap.ADT + "/objectrelations/network", data=body.encode("utf-8"),
        headers={"Content-Type": "application/vnd.sap.adt.objectrelations.request.v1+xml",
                 "Accept": "application/vnd.sap.adt.objectrelations.response.network.v1+xml"}).text or ""
    out = []
    for a in _elements(xml, "objectReference"):
        if a.get("name") and a["name"].upper() != n:
            out.append({"name": a["name"], "type": a.get("type", ""), "uri": a.get("uri", ""),
                        "description": a.get("description", "")})
    return out[:MAX_ITEMS]


def object_dependencies(ctx, object_type: str, name: str, function_group: str | None = None,
                        related_to: str | None = None) -> dict[str, Any]:
    kind = str(object_type or "").strip().upper()
    target = abap._name(related_to, "related_to") if related_to else None
    if kind == "DDLS":
        n = abap._name(name, "name")
        deps = _cds_dependencies(ctx, n)
        out: dict[str, Any] = {"object_type": kind, "name": n, **deps,
                               "source": "the view's own source (FROM, JOIN, associations)"}
        found = deps["data_sources"] + deps["associations"]
    else:
        if kind not in ADT_TYPES:
            raise S4HCError(f"object_type {object_type!r}: use one of {', '.join(ADT_TYPES)}", "INVALID_SCOPE")
        uri, n = _uri(kind, name, function_group)
        related = _network(ctx, uri, n, ADT_TYPES[kind])
        out = {"object_type": kind, "name": n, "count": len(related), "related": related,
               "source": "ADT object relations"}
        found = [r["name"].upper() for r in related]
    if target:
        out["related_to"] = target
        out["relation_exists"] = target in found
    out["data_notice"] = abap.DATA_NOTICE
    return out


def transaction(ctx, name: str) -> dict[str, Any]:
    n = str(name or "").strip().upper()
    if not _TCODE.match(n):
        raise S4HCError(f"name {name!r} is not a transaction code", "INVALID_SCOPE")
    hits = [o for o in abap.search_objects(ctx, n, "TRAN", max_results=20)["objects"] if o["name"].upper() == n]
    if not hits:
        raise S4HCError(f"No transaction {n} on this system.", "SAP_NOT_FOUND")
    out: dict[str, Any] = {"name": n, "description": hits[0]["description"], "package": hits[0]["package"],
                           "uri": hits[0]["uri"]}
    # The program behind it lives in TSTC. n matched _TCODE, so no quote can reach the literal; ADT's data preview
    # takes no bound parameters.
    try:
        tstc = abap_data.execute_sql(ctx, f"SELECT pgmna, dypno FROM tstc WHERE tcode = '{n}'", max_rows=1)["rows"]
        param = abap_data.execute_sql(ctx, f"SELECT param FROM tstcp WHERE tcode = '{n}'", max_rows=1)["rows"]
    except S4HCError as exc:
        if exc.code not in ("UNAUTHORIZED_SCOPE", "SAP_REFUSED", "SAP_FORBIDDEN"):
            raise
        out["program"] = None
        out["note"] = ("The program behind it comes from table TSTC: read only on clients with data preview "
                       "switched on, with your SAP user's table authorization.")
    else:
        row = tstc[0] if tstc else {}
        out.update({"program": row.get("PGMNA") or None, "screen": row.get("DYPNO") or None,
                    "parameters": (param[0].get("PARAM") if param else None) or None})
    out["data_notice"] = abap.DATA_NOTICE
    return out


def type_info(ctx, name: str) -> dict[str, Any]:
    n = abap._name(name, "name")
    try:
        xml = abap._get(ctx, "/ddic/ddl/elementinfo", {"path": n.lower(), "getTargetForAssociation": "false",
                                                        "getExtensionViews": "false", "getSecondaryObjects": "false"},
                        accept="application/vnd.sap.adt.elementinfo+xml")
    except S4HCError as exc:
        if exc.code != "SAP_NOT_FOUND":
            raise
        xml = ""
    infos = list(re.finditer(r"<[\w]*:?elementInfo\b([^>]*)>", xml))
    if infos:
        head = _attrs(infos[0].group(1))
        first = xml[infos[0].end(): infos[1].start() if len(infos) > 1 else len(xml)]
        props = {k: html.unescape(v).strip() for k, v in _ENTRY.findall(first)}
        comps = [{"name": a.get("name", ""), "type": a.get("type", "")}
                 for a in (_attrs(m.group(1)) for m in infos[1:])]
        return {"name": head.get("name", n).upper(), "kind": head.get("type", ""), "properties": props,
                "components": comps[:MAX_ITEMS], "source": "dictionary element info", "data_notice": abap.DATA_NOTICE}
    for kind, path in (("DTEL", "/ddic/dataelements/{name}"), ("DOMA", "/ddic/domains/{name}")):
        try:
            xml = abap._get(ctx, path.format(name=abap._seg(n)), accept="application/*")
        except S4HCError as exc:
            if exc.code == "SAP_NOT_FOUND":
                continue
            raise
        tags = {k: html.unescape(v).strip() for k, v in
                re.findall(r"<[\w]*:(typeKind|typeName|dataType|dataTypeLength|dataTypeDecimals|datatype|length|"
                           r"decimals|shortFieldLabel|mediumFieldLabel|longFieldLabel|headingFieldLabel)>([^<]*)<", xml)}
        return {"name": n, "kind": kind, "properties": tags, "components": [], "source": "dictionary",
                "data_notice": abap.DATA_NOTICE}
    raise S4HCError(f"No dictionary type {n} found (data element, domain, table, structure or CDS view).",
                    "SAP_NOT_FOUND")


DepType = Annotated[str, Field(description="Object type: " + ", ".join(ADT_TYPES))]


def register(mcp: FastMCP) -> None:
    read = {"readOnlyHint": True}

    @mcp.tool(annotations=read)
    def abap_object_dependencies(
        object_type: DepType, name: Annotated[str, Field(description="The object")],
        function_group: Annotated[str | None, Field(description="For FUNC: its function group")] = None,
        related_to: Annotated[str | None, Field(description="Also say whether it relates to this object")] = None,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """What an ABAP object depends on: a CDS view's data sources and associations, or another object's related
        objects. With related_to, also whether a relation to that object exists."""
        return object_dependencies(ctx, object_type, name, function_group, related_to)

    @mcp.tool(annotations=read)
    def abap_transaction(
        name: Annotated[str, Field(description="Transaction code, e.g. VA01")],
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """A transaction's description and package, and the program, screen and parameters behind it."""
        return transaction(ctx, name)

    @mcp.tool(annotations=read)
    def abap_type_info(
        name: Annotated[str, Field(description="A data element, domain, table, structure or CDS view")],
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """What a dictionary type resolves to: its kind, type, length, labels, and components if it has them."""
        return type_info(ctx, name)

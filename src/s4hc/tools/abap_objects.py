"""The rest of DevGenie's ADT change tools: domains and data elements with their attributes, message class
messages, program text elements, service bindings (create, publish, unpublish), moving an object to another
package, and BAdI implementations.

Same gates as tools/abap_write.py on every call (S4HC_ABAP_WRITES, the client's ABAP_WRITES, the person's own SAP
user). Objects without source are changed by lock, PUT of their XML, unlock and activate, as Eclipse ADT does.
Every value put in XML is validated and escaped. Nothing is ever deleted.

Request shapes follow SAP's ADT REST API as Eclipse ADT and the open-source abap-adt-api use it. These object
types vary most across releases, so each is checked live before it is relied on.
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
from .abap_create import _description, _package, _transport
from .abap_write import _AdtSession, _check_writes_allowed, _message, _object, _writer_client

_DATATYPE = re.compile(r"^[A-Z0-9]{1,10}$")
_SELECTION = re.compile(r"^[A-Z][A-Z0-9_]{0,7}$")
_SYMBOL = re.compile(r"^[A-Z0-9]{3}$")
_MSGNO = re.compile(r"^\d{3}$")
_VERSION = re.compile(r"^\d{4}$")
MAX_FIX_VALUES = 500
MAX_MESSAGES = 1000
MAX_TEXTS = 1000
CORE = 'xmlns:adtcore="http://www.sap.com/adt/core"'
HDR = {"Content-Type": "application/*", "Accept": "application/*"}
ADT_TYPES = {"CLAS": "CLAS/OC", "INTF": "INTF/OI", "PROG": "PROG/P", "INCL": "PROG/I", "FUGR": "FUGR/F",
             "DDLS": "DDLS/DF", "BDEF": "BDEF/BDO", "SRVD": "SRVD/SRV", "DDLX": "DDLX/EX", "DCLS": "DCLS/DL",
             "TABL": "TABL/DT", "STRU": "TABL/DS", "FUNC": "FUGR/FF"}


def _x(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _text(value: Any, what: str, limit: int, required: bool = False) -> str:
    t = " ".join(str(value or "").split())
    if len(t) > limit or (required and not t):
        raise S4HCError(f"{what}: {'1-' if required else 'at most '}{limit} characters", "INVALID_SCOPE")
    return t


def _int(value: Any, what: str, low: int, high: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise S4HCError(f"{what} must be a whole number", "INVALID_SCOPE") from None
    if not low <= n <= high:
        raise S4HCError(f"{what} must be {low}-{high}", "INVALID_SCOPE")
    return n


def _dtype(value: Any) -> str:
    dt = str(value or "").strip().upper()
    if not _DATATYPE.match(dt):
        raise S4HCError(f"data_type {value!r}: an ABAP dictionary type (CHAR, NUMC, DEC, INT4, ...)", "INVALID_SCOPE")
    return dt


def _session(ctx) -> _AdtSession:
    _check_writes_allowed()
    s = _AdtSession(_writer_client(ctx))
    s.open()
    return s


def _head(root: str, ns: str, n: str, desc: str, adt_type: str, pkg: str) -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?><{root} {ns} {CORE} adtcore:description="{_x(desc)}" '
            f'adtcore:name="{_x(n)}" adtcore:type="{adt_type}" adtcore:language="EN" adtcore:masterLanguage="EN">'
            f'<adtcore:packageRef adtcore:name="{_x(pkg)}"/>')


def _create(s: _AdtSession, path: str, body: str, transport: str) -> None:
    s._send("POST", abap.ADT + path, params={"corrNr": transport} if transport else None, data=body.encode("utf-8"),
            headers=HDR)


def _locked(s: _AdtSession, uri: str, puts: list[tuple[str, str, str]], transport: str, name: str) -> str:
    """Lock uri, PUT each (target, body, content type), always unlock. Returns the transport used."""
    handle, lock_tr = s.lock(uri)
    try:
        if transport and lock_tr and transport != lock_tr:
            raise S4HCError(f"{name} is locked in transport {lock_tr}, not {transport}: nothing was changed.",
                            "INVALID_SCOPE")
        used = transport or lock_tr
        for target, body, ctype in puts:
            s._send("PUT", target, params={"lockHandle": handle, **({"corrNr": used} if used else {})},
                    data=body.encode("utf-8"), headers={"Content-Type": ctype})
    finally:
        s.unlock(uri, handle)
    return used


_ERROR = re.compile(r'<SEVERITY>\s*(?:E|ERROR|A|ABORT)\s*</SEVERITY>|\b(?:\w+:)?(?:type|severity)="(?:E|A|error|fatal)"',
                    re.IGNORECASE)


def _errors(xml: str) -> bool:
    return bool(_ERROR.search(xml or ""))


def _done(s: _AdtSession, uri: str, name: str, **out) -> dict[str, Any]:
    return {"name": name, **out, "activation": s.activate([(uri, name)])}


# ------------------------------------------------------------------ domains and data elements

def _fixed(values) -> list[dict]:
    values = list(values or [])
    if len(values) > MAX_FIX_VALUES:
        raise S4HCError(f"at most {MAX_FIX_VALUES} fixed values", "INVALID_SCOPE")
    out = []
    for v in values:
        if not isinstance(v, dict):
            raise S4HCError("fixed_values: a list of {low, description, high?}", "INVALID_SCOPE")
        out.append({"low": _text(v.get("low"), "fixed value", 10, True),
                    "high": _text(v.get("high"), "fixed value high", 10),
                    "text": _text(v.get("description", v.get("text")), "fixed value description", 60)})
    return out


def domain(ctx, name: str, package: str, description: str, data_type: str, length: int = 0, decimals: int = 0,
           fixed_values: list | None = None, transport: str | None = None, create: bool = True) -> dict[str, Any]:
    n, pkg, desc, tr = abap._name(name, "name"), _package(package), _description(description), _transport(transport)
    dt, ln, dec = _dtype(data_type), _int(length, "length", 0, 99999), _int(decimals, "decimals", 0, 99)
    fixes = "".join(
        f"<doma:fixValue><doma:position>{i:04d}</doma:position><doma:low>{_x(v['low'])}</doma:low>"
        f"<doma:high>{_x(v['high'])}</doma:high><doma:text>{_x(v['text'])}</doma:text></doma:fixValue>"
        for i, v in enumerate(_fixed(fixed_values), 1))
    ns = 'xmlns:doma="http://www.sap.com/dictionary/domain"'
    body = (_head("doma:domain", ns, n, desc, "DOMA/DD", pkg)
            + f"<doma:content><doma:typeInformation><doma:datatype>{dt}</doma:datatype>"
            f"<doma:length>{ln:06d}</doma:length><doma:decimals>{dec:06d}</doma:decimals></doma:typeInformation>"
            f"<doma:outputInformation><doma:length>{ln:06d}</doma:length><doma:style>00</doma:style>"
            "<doma:conversionExit/><doma:signExists>false</doma:signExists><doma:lowercase>false</doma:lowercase>"
            "<doma:ampmFormat>false</doma:ampmFormat></doma:outputInformation><doma:valueInformation>"
            "<doma:valueTableRef/><doma:appendExists>false</doma:appendExists>"
            f"<doma:fixValues>{fixes}</doma:fixValues></doma:valueInformation></doma:content></doma:domain>")
    s = _session(ctx)
    uri = f"{abap.ADT}/ddic/domains/{abap._seg(n)}"
    if create:
        _create(s, "/ddic/domains", _head("doma:domain", ns, n, desc, "DOMA/DD", pkg) + "</doma:domain>", tr)
    used = _locked(s, uri, [(uri, body, "application/vnd.sap.adt.domains.v2+xml")], tr, n)
    return _done(s, uri, n, object_type="DOMA", created=create, transport=used or None)


def data_element(ctx, name: str, package: str, description: str, domain_name: str | None = None,
                 data_type: str | None = None, length: int = 0, decimals: int = 0, labels: dict | None = None,
                 transport: str | None = None, create: bool = True) -> dict[str, Any]:
    n, pkg, desc, tr = abap._name(name, "name"), _package(package), _description(description), _transport(transport)
    if bool(domain_name) == bool(data_type):
        raise S4HCError("give either domain_name or data_type (with length)", "INVALID_SCOPE")
    if domain_name:
        kind, type_name, dt = "domain", abap._name(domain_name, "domain_name"), ""
    else:
        kind, type_name, dt = "predefinedAbapType", "", _dtype(data_type)
    ln, dec = _int(length, "length", 0, 99999), _int(decimals, "decimals", 0, 99)
    lab = labels if isinstance(labels, dict) else {}
    texts = [(k, _text(lab.get(k, desc[:size]), f"{k} label", size), size)
             for k, size in (("short", 10), ("medium", 20), ("long", 40), ("heading", 55))]
    ns = 'xmlns:blue="http://www.sap.com/wbobj/dictionary/dtel"'
    body = (_head("blue:wbobj", ns, n, desc, "DTEL/DE", pkg)
            + '<dtel:dataElement xmlns:dtel="http://www.sap.com/adt/dictionary/dataelements">'
            f"<dtel:typeKind>{kind}</dtel:typeKind><dtel:typeName>{_x(type_name)}</dtel:typeName>"
            f"<dtel:dataType>{dt}</dtel:dataType><dtel:dataTypeLength>{ln:06d}</dtel:dataTypeLength>"
            f"<dtel:dataTypeDecimals>{dec:06d}</dtel:dataTypeDecimals>"
            + "".join(f"<dtel:{k}FieldLabel>{_x(t)}</dtel:{k}FieldLabel><dtel:{k}FieldLength>{size}"
                      f"</dtel:{k}FieldLength>" for k, t, size in texts)
            + "<dtel:searchHelp/><dtel:searchHelpParameter/><dtel:setGetParameter/><dtel:defaultComponentName/>"
            "<dtel:deactivateInputHistory>false</dtel:deactivateInputHistory><dtel:changeDocument>false"
            "</dtel:changeDocument><dtel:leftToRightDirection>false</dtel:leftToRightDirection>"
            "<dtel:deactivateBIDIFiltering>false</dtel:deactivateBIDIFiltering></dtel:dataElement></blue:wbobj>")
    s = _session(ctx)
    uri = f"{abap.ADT}/ddic/dataelements/{abap._seg(n)}"
    if create:
        _create(s, "/ddic/dataelements", _head("blue:wbobj", ns, n, desc, "DTEL/DE", pkg) + "</blue:wbobj>", tr)
    used = _locked(s, uri, [(uri, body, "application/vnd.sap.adt.dataelements.v2+xml")], tr, n)
    return _done(s, uri, n, object_type="DTEL", created=create, transport=used or None)


# ------------------------------------------------------------------ message classes and text elements

def message_class(ctx, name: str, package: str, description: str, messages: list,
                  transport: str | None = None) -> dict[str, Any]:
    """Sets the message class's messages: the list replaces the current ones."""
    n, pkg, desc, tr = abap._name(name, "name"), _package(package), _description(description), _transport(transport)
    messages = list(messages or [])
    if not messages or len(messages) > MAX_MESSAGES:
        raise S4HCError(f"messages: 1-{MAX_MESSAGES}", "INVALID_SCOPE")
    rows = []
    for m in messages:
        no = str(m.get("number", "")).strip() if isinstance(m, dict) else ""
        if not _MSGNO.match(no):
            raise S4HCError("messages: a list of {number: '000'-'999', text, self_explanatory?}", "INVALID_SCOPE")
        rows.append((no, _text(m.get("text", m.get("shortText")), f"message {no}", 73, True),
                     "true" if m.get("self_explanatory", m.get("selfExplanatory", True)) else "false"))
    if len({r[0] for r in rows}) != len(rows):
        raise S4HCError("messages: each number once", "INVALID_SCOPE")
    ns = 'xmlns:mc="http://www.sap.com/adt/MessageClass"'
    body = (_head("mc:messageClass", ns, n, desc, "MSAG/N", pkg)
            + "".join(f'<mc:messages mc:msgno="{no}" mc:msgtext="{_x(t)}" mc:selfexplainatory="{se}" '
                      'mc:documented="false"/>' for no, t, se in rows) + "</mc:messageClass>")
    s = _session(ctx)
    uri = f"{abap.ADT}/messageclass/{abap._seg(n)}"
    used = _locked(s, uri, [(uri, body, "application/vnd.sap.adt.mc.messageclass+xml")], tr, n)
    return _done(s, uri, n, object_type="MSAG", messages=len(rows), transport=used or None)


def _pairs(values, what: str) -> list[tuple[str, Any]]:
    if not isinstance(values, dict) or len(values) > MAX_TEXTS:
        raise S4HCError(f"{what}: an object of at most {MAX_TEXTS} entries", "INVALID_SCOPE")
    return [(str(k).strip().upper(), v) for k, v in values.items()]


def text_elements(ctx, program: str, symbols: dict | None = None, selections: dict | None = None,
                  headings: str | None = None, transport: str | None = None) -> dict[str, Any]:
    """Sets a program's text symbols ({'001': 'Text'}), selection texts ({'P_DATE': 'Date'}) and list heading."""
    n, tr = abap._name(program, "program"), _transport(transport)
    parts: dict[str, str] = {}
    if symbols is not None:
        lines = []
        for key, v in _pairs(symbols, "symbols"):
            if not _SYMBOL.match(key):
                raise S4HCError(f"text symbol {key!r}: three letters or digits, e.g. 001", "INVALID_SCOPE")
            t = _text(v, f"text symbol {key}", 132, True)
            lines.append(f"@MaxLength:{len(t)}\n{key}={t}")
        parts["symbols"] = "\n".join(lines) + "\n"
    if selections is not None:
        lines = []
        for key, v in _pairs(selections, "selections"):
            if not _SELECTION.match(key):
                raise S4HCError(f"selection text {key!r}: a parameter or select-option name", "INVALID_SCOPE")
            lines.append(f"{key:<8}={_text(v, f'selection text {key}', 30, True)}")
        parts["selections"] = "\n".join(lines) + "\n"
    if headings is not None:
        parts["headings"] = f"listHeader={_text(headings, 'list heading', 70)}\n"
    if not parts:
        raise S4HCError("give symbols, selections or headings", "INVALID_SCOPE")
    s = _session(ctx)
    base = f"{abap.ADT}/textelements/programs/{abap._seg(n)}"
    used = _locked(s, base, [(f"{base}/source/{p}", t, "text/plain; charset=utf-8") for p, t in parts.items()],
                   tr, n)
    return _done(s, f"{abap.ADT}/programs/programs/{abap._seg(n)}", n, object_type="TEXT", updated=list(parts),
                 transport=used or None)


# ------------------------------------------------------------------ service bindings

def _versions(odata_version: str, service_version: str) -> tuple[str, str]:
    ov, sv = str(odata_version or "V4").strip().upper(), str(service_version or "0001").strip()
    if ov not in ("V2", "V4") or not _VERSION.match(sv):
        raise S4HCError("odata_version V2 or V4, service_version like 0001", "INVALID_SCOPE")
    return ov, sv


def service_binding(ctx, name: str, package: str, description: str, service_definition: str,
                    binding_type: str = "UI", odata_version: str = "V4", transport: str | None = None,
                    service_version: str = "0001") -> dict[str, Any]:
    n, pkg, desc, tr = abap._name(name, "name"), _package(package), _description(description), _transport(transport)
    srvd = abap._name(service_definition, "service_definition")
    bt = str(binding_type or "UI").strip().upper()
    if bt not in ("UI", "WEB_API"):
        raise S4HCError("binding_type UI or WEB_API", "INVALID_SCOPE")
    ov, sv = _versions(odata_version, service_version)
    ns = 'xmlns:srvb="http://www.sap.com/adt/ddic/ServiceBindings"'
    body = (_head("srvb:serviceBinding", ns, n, desc, "SRVB/SVB", pkg)
            + f'<srvb:services srvb:name="{_x(n)}"><srvb:content srvb:version="{sv}">'
            f'<srvb:serviceDefinition adtcore:name="{_x(srvd)}"/></srvb:content></srvb:services>'
            f'<srvb:binding srvb:type="ODATA" srvb:version="{ov}" srvb:category="{0 if bt == "UI" else 1}">'
            '<srvb:implementation adtcore:name=""/></srvb:binding></srvb:serviceBinding>')
    s = _session(ctx)
    _create(s, "/businessservices/bindings", body, tr)
    uri = f"{abap.ADT}/businessservices/bindings/{abap._seg(n)}"
    return _done(s, uri, n, object_type="SRVB", created=True, binding_type=bt, odata_version=ov,
                 transport=tr or None, next="Publish it with abap_publish_service_binding to make it callable.")


def publish_service_binding(ctx, name: str, odata_version: str = "V4", service_version: str = "0001",
                            unpublish: bool = False) -> dict[str, Any]:
    n = abap._name(name, "name")
    ov, sv = _versions(odata_version, service_version)
    uri = f"{abap.ADT}/businessservices/bindings/{abap._seg(n)}"
    body = (f'<?xml version="1.0" encoding="UTF-8"?><adtcore:objectReferences {CORE}>'
            f'<adtcore:objectReference adtcore:uri="{_x(uri)}" adtcore:name="{_x(n)}"/></adtcore:objectReferences>')
    job = "unpublishjobs" if unpublish else "publishjobs"
    s = _session(ctx)
    r = s._send("POST", f"{abap.ADT}/businessservices/odata{ov.lower()}/{job}",
                params={"servicename": n, "serviceversion": sv}, data=body.encode("utf-8"),
                headers={"Content-Type": "application/xml", "Accept": "application/xml"})
    # Fail closed: only SAP's own status of success counts, never a missing one.
    sev = re.search(r"<SEVERITY>([^<]*)</SEVERITY>", r.text or "", re.IGNORECASE)
    ok = bool(sev) and sev.group(1).strip().upper() in ("OK", "S", "SUCCESS", "I", "W") and not _errors(r.text)
    out = {"name": n, "unpublished" if unpublish else "published": ok, "message": _message(r.text)}
    if not sev:
        out["note"] = "SAP gave no status for the job: check the binding in ADT before relying on it."
    return out


# ------------------------------------------------------------------ package moves and BAdIs

def change_package(ctx, object_type: str, name: str, old_package: str, new_package: str,
                   transport: str | None = None, function_group: str | None = None) -> dict[str, Any]:
    kind = str(object_type or "").strip().upper()
    uri, _, n = _object(kind, name, function_group, None)
    old, new, tr = _package(old_package), _package(new_package), _transport(transport)
    if new.startswith("$") and not old.startswith("$"):
        raise S4HCError("moving an object into a local ($) package isn't supported", "INVALID_SCOPE")
    if old == new:
        raise S4HCError("old_package and new_package are the same", "INVALID_SCOPE")
    body = ('<?xml version="1.0" encoding="UTF-8"?><generic:genericRefactoring '
            f'{CORE} xmlns:generic="http://www.sap.com/adt/refactoring/genericrefactoring" '
            'xmlns:changepackage="http://www.sap.com/adt/refactoring/changepackagerefactoring">'
            f"<generic:title>Change Package</generic:title><generic:adtObjectUri>{_x(uri)}</generic:adtObjectUri>"
            f'<generic:affectedObjects><generic:affectedObject adtcore:name="{_x(n)}" adtcore:type="{ADT_TYPES[kind]}" '
            f'adtcore:uri="{_x(uri)}"><generic:userContent/></generic:affectedObject></generic:affectedObjects>'
            f"<generic:transport>{_x(tr)}</generic:transport>"
            "<generic:ignoreSyntaxErrorsAllowed>false</generic:ignoreSyntaxErrorsAllowed>"
            "<generic:ignoreSyntaxErrors>false</generic:ignoreSyntaxErrors><generic:userContent>"
            f"<changepackage:changePackageRefactoring><changepackage:oldPackage>{_x(old)}</changepackage:oldPackage>"
            f"<changepackage:newPackage>{_x(new)}</changepackage:newPackage></changepackage:changePackageRefactoring>"
            "</generic:userContent></generic:genericRefactoring>")
    rel = "http://www.sap.com/adt/relations/refactoring/changepackage"
    s = _session(ctx)
    preview = s._send("POST", abap.ADT + "/refactorings", params={"step": "preview", "rel": rel},
                      data=body.encode("utf-8"), headers=HDR).text or ""
    # SAP's refactoring framework locks the object and checks the transport itself, and reports what is wrong in
    # the preview: an error there stops here, before anything moves.
    if _errors(preview):
        raise S4HCError(f"SAP refused to move {n}: {_message(preview)}. Nothing was moved.", "SAP_REFUSED")
    if "genericRefactoring" not in preview:
        raise S4HCError(f"SAP returned no preview for moving {n}; nothing was moved.", "SAP_REFUSED")
    # The preview echoes the refactoring with SAP's checks filled in; execute takes it back.
    done = s._send("POST", abap.ADT + "/refactorings", params={"step": "execute"}, data=preview.encode("utf-8"),
                   headers=HDR).text or ""
    moved = not _errors(done)
    return {"object_type": kind, "name": n, "old_package": old, "new_package": new, "transport": tr or None,
            "moved": moved, **({} if moved else {"message": _message(done)})}


def badi_implementation(ctx, enho_name: str, package: str, description: str, enhancement_spot: str, badi_name: str,
                        implementation_name: str, implementing_class: str, transport: str | None = None,
                        short_text: str | None = None) -> dict[str, Any]:
    enho, pkg, desc, tr = (abap._name(enho_name, "enho_name"), _package(package), _description(description),
                           _transport(transport))
    spot, badi = abap._name(enhancement_spot, "enhancement_spot"), abap._name(badi_name, "badi_name")
    impl = abap._name(implementation_name, "implementation_name")
    cls = abap._name(implementing_class, "implementing_class")
    text = _text(short_text or desc, "short_text", 60, True)
    ns = 'xmlns:enho="http://www.sap.com/adt/enhancements/enho"'
    body = (_head("enho:objectData", ns, enho, desc, "ENHO/XHB", pkg)
            + '<enho:contentCommon enho:toolType="BADI_IMPL" enho:adjustmentStatus="adjusted"/>'
            '<enho:contentSpecific><enho:badiTechnology><enho:badiImplementations>'
            f'<enho:badiImplementation enho:name="{_x(impl)}" enho:shortText="{_x(text)}" '
            'enho:isActiveImplementation="true" enho:isDefaultImplementation="false">'
            f'<enho:enhancementSpot adtcore:name="{_x(spot)}"/><enho:badiDefinition adtcore:name="{_x(badi)}"/>'
            f'<enho:implementingClass adtcore:name="{_x(cls)}"/></enho:badiImplementation>'
            "</enho:badiImplementations></enho:badiTechnology></enho:contentSpecific></enho:objectData>")
    s = _session(ctx)
    _create(s, "/enhancements/enhoxhb", body, tr)
    uri = f"{abap.ADT}/enhancements/enhoxhb/{abap._seg(enho)}"
    return _done(s, uri, enho, object_type="ENHO", created=True, transport=tr or None)


# ------------------------------------------------------------------ tools

Transport = Annotated[str | None, Field(description="Transport request (none for $TMP)")]
Pkg = Annotated[str, Field(description="Package ($TMP for local)")]
Desc = Annotated[str, Field(description="Short description, at most 60 characters")]


def register(mcp: FastMCP) -> None:
    change = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False}
    replaces = {**change, "destructiveHint": True}

    @mcp.tool(annotations=replaces)
    def abap_save_domain(
        name: Annotated[str, Field(description="Domain name")], package: Pkg, description: Desc,
        data_type: Annotated[str, Field(description="CHAR, NUMC, DEC, INT4, DATS, CURR, QUAN, ...")],
        length: Annotated[int, Field(description="Length (CHAR, NUMC, DEC, ...)")] = 0,
        decimals: Annotated[int, Field(description="Decimals (DEC, CURR, QUAN)")] = 0,
        fixed_values: Annotated[list[dict] | None, Field(description="[{low, description, high?}]")] = None,
        create: Annotated[bool, Field(description="true: a new domain; false: replace an existing one's settings")]
        = True,
        transport: Transport = None, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Create a domain, or replace an existing domain's type, length and fixed values, then activate it.
        Confirm with the user before replacing an existing one."""
        return domain(ctx, name, package, description, data_type, length, decimals, fixed_values, transport, create)

    @mcp.tool(annotations=replaces)
    def abap_save_data_element(
        name: Annotated[str, Field(description="Data element name")], package: Pkg, description: Desc,
        domain_name: Annotated[str | None, Field(description="Its domain (or give data_type)")] = None,
        data_type: Annotated[str | None, Field(description="A predefined type instead of a domain")] = None,
        length: int = 0, decimals: int = 0,
        labels: Annotated[dict | None, Field(description="{short (10), medium (20), long (40), heading (55)}; "
                                             "default: the description")] = None,
        create: Annotated[bool, Field(description="true: new; false: replace an existing one's settings")] = True,
        transport: Transport = None, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Create a data element, or replace an existing one's type and field labels, then activate it."""
        return data_element(ctx, name, package, description, domain_name, data_type, length, decimals, labels,
                            transport, create)

    @mcp.tool(annotations=replaces)
    def abap_save_message_class(
        name: Annotated[str, Field(description="Message class (create it first with abap_create_object MSAG)")],
        package: Pkg, description: Desc,
        messages: Annotated[list[dict], Field(description="All its messages: [{number: '001', text (73), "
                                              "self_explanatory?}]; replaces the current ones")],
        transport: Transport = None, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Set a message class's messages (the list replaces them all) and activate it."""
        return message_class(ctx, name, package, description, messages, transport)

    @mcp.tool(annotations=replaces)
    def abap_save_text_elements(
        program: Annotated[str, Field(description="The program")],
        symbols: Annotated[dict | None, Field(description="Text symbols {'001': 'Text'} (replaces them)")] = None,
        selections: Annotated[dict | None, Field(description="Selection texts {'P_DATE': 'Date'}")] = None,
        headings: Annotated[str | None, Field(description="List heading")] = None,
        transport: Transport = None, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Set a program's text elements (symbols, selection texts, list heading) and activate them."""
        return text_elements(ctx, program, symbols, selections, headings, transport)

    @mcp.tool(annotations=change)
    def abap_create_service_binding(
        name: Annotated[str, Field(description="Service binding name, e.g. ZUI_TRAVEL_O4")], package: Pkg,
        description: Desc,
        service_definition: Annotated[str, Field(description="The service definition (SRVD) to bind")],
        binding_type: Annotated[str, Field(description="UI (Fiori) or WEB_API")] = "UI",
        odata_version: Annotated[str, Field(description="V2 or V4")] = "V4",
        transport: Transport = None, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Create a service binding for a service definition and activate it. Publish it afterwards."""
        return service_binding(ctx, name, package, description, service_definition, binding_type, odata_version,
                               transport)

    @mcp.tool(annotations=replaces)  # unpublish takes a live service offline
    def abap_publish_service_binding(
        name: Annotated[str, Field(description="Service binding name")],
        odata_version: Annotated[str, Field(description="V2 or V4, as the binding")] = "V4",
        unpublish: Annotated[bool, Field(description="true to unpublish instead")] = False,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Publish (or unpublish) a service binding's OData service on the system. Unpublishing takes the
        service offline: confirm with the user first."""
        return publish_service_binding(ctx, name, odata_version, unpublish=unpublish)

    @mcp.tool(annotations=replaces)
    def abap_change_package(
        object_type: abap.ObjectType, name: Annotated[str, Field(description="The object")],
        old_package: Annotated[str, Field(description="Its current package")],
        new_package: Annotated[str, Field(description="The package to move it to")],
        transport: Transport = None,
        function_group: Annotated[str | None, Field(description="For FUNC: its function group")] = None,
        tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Move an ABAP object to another package (a transportable target needs a transport). Confirm first."""
        return change_package(ctx, object_type, name, old_package, new_package, transport, function_group)

    @mcp.tool(annotations=change)
    def abap_create_badi_implementation(
        enho_name: Annotated[str, Field(description="The enhancement implementation (container) to create")],
        package: Pkg, description: Desc,
        enhancement_spot: Annotated[str, Field(description="The BAdI's enhancement spot")],
        badi_name: Annotated[str, Field(description="The BAdI definition")],
        implementation_name: Annotated[str, Field(description="The BAdI implementation's name")],
        implementing_class: Annotated[str, Field(description="Its class (create it first, with the BAdI's "
                                                 "interface)")],
        transport: Transport = None, tenant: TenantArg = None, ctx: Context = None,
    ) -> dict[str, Any]:
        """Create a BAdI enhancement implementation that calls an existing class, then activate it."""
        return badi_implementation(ctx, enho_name, package, description, enhancement_spot, badi_name,
                                   implementation_name, implementing_class, transport)

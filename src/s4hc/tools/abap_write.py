"""ABAP write tools over ADT (phase 2a): change an existing object's source and activate objects.

The only place in this server that changes anything in SAP. Everything else, the finance tools and the ABAP
read tools included, is GET only. Three gates, all off by default, and all must open:

1. The server: S4HC_ABAP_WRITES=true, and S4HC_TOOLSETS names "abap" (server.py registers these tools only then).
2. The client: S4HC_TENANT_<NAME>_ABAP_WRITES=true. Set it on DEV systems only.
3. The person: on the Claude connector, the developer's own SAP user (USER_DESTINATION, principal propagation),
   so SAP's own authorizations (S_DEVELOP, S_TRANSPRT, the package) decide, and SAP records who changed what.
   Or PERSONAL_LOGIN: the person's own SAP user and password over the destination's route (personal_login.py).

Gates 2 and 3 hold in every deployment shape, not only on the connector: without a chosen client that has
ABAP_WRITES and a propagated developer token, nothing writes (a communication user, a shared destination or
x-s4hc-* header credentials never do). Local changes are DevGenie's job.

One write is one tool call in one stateful ADT session, as DevGenie does it: fetch a CSRF token, lock the
object's source, PUT the new source (with the transport, if any), always unlock, then activate if asked. A lock
never outlives the call. Nothing runs code (no class runs, no reports), and source is never logged.
"""

from __future__ import annotations

import html
import os
import re
from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from .. import tenants
from ..client import S4HCError, _read_capped
from ..tenants import TenantArg
from . import abap

MAX_SOURCE_BYTES = 1_000_000
_TRANSPORT = re.compile(r"^[A-Z0-9]{3}K\d{6}$")
LOCK_ACCEPT = "application/*,application/vnd.sap.as+xml;charset=UTF-8;dataname=com.sap.adt.lock.result"


def writes_enabled() -> bool:
    return os.getenv("S4HC_ABAP_WRITES", "").strip().lower() == "true"


def _check_writes_allowed() -> None:
    if not writes_enabled():
        raise S4HCError("ABAP changes are switched off on this server (S4HC_ABAP_WRITES).", "DISABLED")
    chosen = tenants.current()
    if chosen is None or not chosen.abap_writes:
        name = chosen.name if chosen else "this client"
        raise S4HCError(f'ABAP changes are not allowed on "{name}": only DEV clients the connector\'s admins have '
                        f"opened for them (S4HC_TENANT_{name.upper()}_ABAP_WRITES).", "UNAUTHORIZED_SCOPE")


def _object(object_type: str, name: str, function_group: str | None, include: str | None) -> tuple[str, str, str]:
    """(object URI, source URI, name) under /sap/bc/adt, validated as in the read tools."""
    kind = str(object_type or "").strip().upper()
    n = abap._name(name, "name")
    if kind == "FUNC":
        if not function_group:
            raise S4HCError("A function module needs function_group (its function group's name)", "INVALID_SCOPE")
        g = abap._name(function_group, "function_group")
        obj = f"/functions/groups/{abap._seg(g)}/fmodules/{abap._seg(n)}"
        src = obj + "/source/main"
    elif kind in abap.SOURCE_PATHS:
        src = abap.SOURCE_PATHS[kind].format(name=abap._seg(n))
        obj = src[: -len("/source/main")]
    else:
        raise S4HCError(f"object_type {object_type!r}: use one of {', '.join(abap.OBJECT_TYPES)}", "INVALID_SCOPE")
    if include:
        if kind != "CLAS" or include not in abap.CLASS_INCLUDES:
            raise S4HCError(f"include is only for classes: one of {', '.join(abap.CLASS_INCLUDES)}", "INVALID_SCOPE")
        src = f"{obj}/includes/{include}"
    return abap.ADT + obj, abap.ADT + src, n


class _AdtSession:
    """One stateful ADT session on a client's requests.Session (its auth, proxy and sap-client)."""

    def __init__(self, client) -> None:
        self.client = client
        self.session = client.session
        self.token = ""
        self.action = "change"  # "check" for the analysis tools (tools/abap_analysis.py): nothing is saved

    def _send(self, method: str, path: str, params=None, data=None, headers=None):
        url = self.client.base_url + path
        h = {"X-sap-adt-sessiontype": "stateful", **(headers or {})}
        if method != "GET":
            h["x-csrf-token"] = self.token
        try:
            r = _read_capped(self.session.request(method, url, params=params, data=data, headers=h,
                                                  timeout=self.client.timeout, allow_redirects=False, stream=True))
        except S4HCError:  # the answer was too large (_read_capped)
            raise
        except Exception as exc:  # noqa: BLE001 — never retried: a change may or may not have been made
            raise S4HCError(f"Connection error to SAP during {method}: {exc.__class__.__name__}",
                            "SAP_UNAVAILABLE") from exc
        if r.status_code == 403 and str(r.headers.get("x-csrf-token", "")).lower() == "required":
            raise S4HCError("SAP refused the session's CSRF token; nothing was changed. Try again.", "SAP_UNAVAILABLE")
        if method != "GET" and r.status_code >= 400 and r.status_code != 401:
            # SAP's own words: a lock held by someone else, a missing authorization, a wrong transport, ...
            hint = ((" Your SAP user may lack the authorization (S_DEVELOP, S_TRANSPRT, the package), or someone "
                     "else holds the lock.") if self.action == "change" else
                    " Your SAP user may lack the authorization for this check.") if r.status_code == 403 else ""
            raise S4HCError(f"SAP refused the {self.action} ({r.status_code}): {_message(r.text)}.{hint}",
                            "SAP_REFUSED")
        try:
            self.client._raise_for_status(r, url)
        except S4HCError as exc:
            if exc.code in ("SAP_FORBIDDEN", "SAP_NOT_FOUND"):
                raise S4HCError("ABAP Development Tools aren't open to your SAP user on that system (/sap/bc/adt): "
                                "check its developer authorizations and the Cloud Connector.", exc.code) from exc
            raise
        return r

    def open(self) -> None:
        r = self._send("GET", abap.ADT + "/discovery", headers={"x-csrf-token": "Fetch",
                                                               "Accept": "application/atomsvc+xml"})
        self.token = r.headers.get("x-csrf-token", "")
        if not self.token:
            raise S4HCError("SAP gave no CSRF token for a change; nothing was changed.", "SAP_UNAVAILABLE")

    def lock(self, uri: str) -> tuple[str, str]:
        r = self._send("POST", uri, params={"_action": "LOCK", "accessMode": "MODIFY"},
                       headers={"Accept": LOCK_ACCEPT})
        body = r.text or ""
        handle = r.headers.get("sap-adt-locking-handle") or _tag(body, "LOCK_HANDLE")
        if not handle:
            raise S4HCError("SAP locked nothing (no lock handle came back); nothing was changed.", "SAP_REFUSED")
        return handle, _tag(body, "CORRNR")

    def unlock(self, uri: str, handle: str) -> bool:
        try:
            self._send("POST", uri, params={"_action": "UNLOCK", "lockHandle": handle})
            return True
        except S4HCError:
            return False

    def put_source(self, uri: str, source: str, handle: str, transport: str) -> None:
        params = {"lockHandle": handle, **({"corrNr": transport} if transport else {})}
        self._send("PUT", uri, params=params, data=source.encode("utf-8"),
                   headers={"Content-Type": "text/plain; charset=utf-8"})

    def activate(self, refs: list[tuple[str, str]]) -> dict[str, Any]:
        body = ('<?xml version="1.0" encoding="UTF-8"?>\n<adtcore:objectReferences '
                'xmlns:adtcore="http://www.sap.com/adt/core">\n'
                + "".join(f'  <adtcore:objectReference adtcore:uri="{html.escape(u, quote=True)}" '
                          f'adtcore:name="{html.escape(n, quote=True)}"/>\n' for u, n in refs)
                + "</adtcore:objectReferences>")
        r = self._send("POST", abap.ADT + "/activation", params={"method": "activate", "preauditRequested": "true"},
                       data=body.encode("utf-8"), headers={"Content-Type": "application/xml", "Accept": "application/xml"})
        return _activation_messages(r.text or "")


def _writer_client(ctx: Context | None):
    """The developer's own propagated client, in every deployment shape (module docstring, gate 3)."""
    if abap.resolve_connection(ctx).source not in ("tenant_propagated", "tenant_personal"):
        chosen = tenants.current()
        name = chosen.name if chosen else "this client"
        raise S4HCError(f'ABAP changes on "{name}" need your own SAP user: the client must be set up with '
                        "S4HC_TENANT_<NAME>_USER_DESTINATION or PERSONAL_LOGIN, and the call must come through the "
                        "connector.",
                        "UNAUTHORIZED_SCOPE")
    return abap.get_client(ctx)


def _tag(xml: str, tag: str) -> str:
    m = re.search(rf"<{tag}>([^<]*)</{tag}>", xml, re.IGNORECASE)
    return html.unescape(m.group(1).strip()) if m else ""


def _message(text: str) -> str:
    t = _tag(text, "message") or re.sub(r"<[^>]+>", " ", text or "")
    return " ".join(t.split())[:300] or "(no message)"


def _activation_messages(xml: str) -> dict[str, Any]:
    errors, warnings = [], []
    for m in re.finditer(r"<msg\b([^>]*)>(.*?)</msg>", xml, re.DOTALL):
        attrs = dict(re.findall(r'(\w+)="([^"]*)"', m.group(1)))
        text = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", m.group(2))).split())
        pos = re.search(r"#start=(\d+),(\d+)", html.unescape(attrs.get("href", "")))
        entry = {"text": text or "(SAP sent no text)", **({"line": int(pos.group(1))} if pos else {})}
        (errors if attrs.get("type", "").upper() in ("E", "A") else warnings).append(entry)
    return {"activated": not errors, "errors": errors, "warnings": warnings}


def update_source(ctx: Context | None, object_type: str, name: str, source: str, function_group: str | None = None,
                  include: str | None = None, transport: str | None = None, activate: bool = True) -> dict[str, Any]:
    _check_writes_allowed()
    obj, src, n = _object(object_type, name, function_group, include)
    if not isinstance(source, str) or not source.strip():
        raise S4HCError("source is empty: send the object's complete new source", "INVALID_SCOPE")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise S4HCError(f"source is over {MAX_SOURCE_BYTES} bytes", "INVALID_SCOPE")
    tr = str(transport or "").strip().upper()
    if tr and not _TRANSPORT.match(tr):
        raise S4HCError(f"transport {transport!r} is not a transport request number (e.g. S4HK900123)", "INVALID_SCOPE")
    session = _AdtSession(_writer_client(ctx))
    session.open()
    handle, lock_transport = session.lock(src)
    if tr and lock_transport and tr != lock_transport:
        session.unlock(src, handle)
        raise S4HCError(f"{n} is locked in transport {lock_transport}, not {tr}: nothing was changed. Use "
                        f"{lock_transport}, or release that lock first.", "INVALID_SCOPE")
    effective = tr or lock_transport
    try:
        session.put_source(src, source, handle, effective)
    except S4HCError as exc:
        if not session.unlock(src, handle):
            raise S4HCError(f"{str(exc).split('] ', 1)[-1]} SAP also didn't confirm the unlock of {n}: it frees itself when the session "
                            "ends; check SM12 if it stays locked.", exc.code) from exc
        raise
    unlocked = session.unlock(src, handle)
    out: dict[str, Any] = {"object_type": str(object_type).upper(), "name": n, "saved": True,
                           "transport": effective or None, "unlocked": unlocked}
    if not unlocked:
        out["warning"] = f"{n} was saved but SAP didn't confirm the unlock; it frees itself when the session ends."
    if activate:
        out["activation"] = session.activate([(obj, n)])
        if not out["activation"]["activated"]:
            out["next"] = "Saved inactive: fix the errors and send the source again."
    return out


def activate_objects(ctx: Context | None, object_type: str, name: str,
                     function_group: str | None = None) -> dict[str, Any]:
    _check_writes_allowed()
    obj, _, n = _object(object_type, name, function_group, None)
    session = _AdtSession(_writer_client(ctx))
    session.open()
    return {"object_type": str(object_type).upper(), "name": n, **session.activate([(obj, n)])}


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False})
    def abap_update_source(
        object_type: abap.ObjectType,
        name: Annotated[str, Field(description="The existing object's name, e.g. ZCL_SALES_ORDER")],
        source: Annotated[str, Field(description="The object's complete new source (it replaces all of it)")],
        function_group: Annotated[str | None, Field(description="For FUNC: its function group")] = None,
        include: Annotated[str | None, Field(description="For CLAS only: " + ", ".join(abap.CLASS_INCLUDES))] = None,
        transport: Annotated[str | None, Field(description="Transport request for a transportable package, e.g. "
                                               "S4HK900123 (none for $TMP)")] = None,
        activate: Annotated[bool, Field(description="Activate after saving (default true)")] = True,
        tenant: TenantArg = None,
        ctx: Context = None,
    ) -> dict[str, Any]:
        """Replace the source of an existing ABAP object on a DEV system and (by default) activate it, as your
        own SAP user. Read the current source with abap_get_source first and send the complete new source.
        Confirm with the user before calling. Activation errors come back with line numbers; the object then
        stays saved but inactive."""
        return update_source(ctx, object_type, name, source, function_group, include, transport, activate)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True})
    def abap_activate(
        object_type: abap.ObjectType,
        name: Annotated[str, Field(description="The object's name")],
        function_group: Annotated[str | None, Field(description="For FUNC: its function group")] = None,
        tenant: TenantArg = None,
        ctx: Context = None,
    ) -> dict[str, Any]:
        """Activate an ABAP object on a DEV system, as your own SAP user. Returns errors and warnings with
        line numbers."""
        return activate_objects(ctx, object_type, name, function_group)

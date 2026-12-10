"""Governance controls required by SAP's third-party MCP reference
architecture (architecture.learning.sap.com/docs/ref-arch/137800) and
API Policy v.4.2026a §2.1 / §2.2.2:

* backend-enforced data scope (allowed company codes / cost centers),
* audit log of every tool call (tool, scope keys, duration, outcome — never
  credentials, never row data),
* MCP-level rate limit per connection, plus a global ceiling, that stays below
  the SAP API's own limits.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass

import anyio
from fastmcp import Context
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.tools.base import ToolResult
from mcp.types import TextContent

from . import connector, person_signin, personal_login, tenants
from .client import S4HCError, validate_id

log = logging.getLogger("s4hc-mcp.audit")

HEADER_PREFIX = "x-s4hc-"
SCOPE_ARG_KEYS = (
    "company_code", "controlling_area", "cost_centers", "cost_center", "profit_centers", "gl_accounts",
    "fiscal_year", "compare_fiscal_year", "period_from", "period_to", "fiscal_year_from", "fiscal_year_to",
    "dimension", "service", "entity_set",
    # ABAP tools: which object a developer searched for or read (repository names, never source)
    "query", "object_type", "name", "function_group", "include", "package", "transport", "activate",
    "check_variant", "number", "status", "replace_all", "table", "max_rows", "program", "old_package",
    "new_package", "service_definition", "unpublish", "enho_name", "badi_name", "create", "related_to",
)


def _header(ctx: Context | None, name: str) -> str | None:
    try:
        request = ctx.request_context.request  # type: ignore[union-attr]
        if request is None:
            return None
        v = request.headers.get(name)
        return v if v is not None else None
    except Exception:  # noqa: BLE001
        return None


def _csv(value: str) -> frozenset[str]:
    return frozenset(validate_id(v, "allowlist entry") for v in value.split(",") if v.strip())


_TENANT_SCOPE = {"S4HC_ALLOWED_COMPANY_CODES": "company_codes", "S4HC_ALLOWED_COST_CENTERS": "cost_centers"}


def _allowlist(ctx: Context | None, header: str, env: str, what: str) -> frozenset[str]:
    """Effective allowlist. The deployment's env list is a ceiling a connection
    header can only narrow; a header that is present but names nothing, or
    names nothing inside the ceiling, is refused rather than read as 'no limit'."""
    chosen = tenants.current()  # a named client's own scope (S4HC_TENANT_<NAME>_ALLOWED_*), never another's
    ceiling = _csv((getattr(chosen, _TENANT_SCOPE[env]) if chosen else os.getenv(env)) or "")
    raw = _header(ctx, HEADER_PREFIX + header)
    if raw is None:
        return ceiling
    # Present means "scope this connection": a blank value (an unset template
    # variable) or ',' is refused, never read as "no limit".
    requested = _csv(raw)
    if not requested:
        raise S4HCError(f"x-s4hc-{header} is present but lists no {what}", "UNAUTHORIZED_SCOPE")
    effective = requested & ceiling if ceiling else requested
    if not effective:
        raise S4HCError(f"x-s4hc-{header} names no {what} inside this deployment's {env}", "UNAUTHORIZED_SCOPE")
    return effective


@dataclass(frozen=True)
class Scope:
    company_codes: frozenset[str]  # empty = unrestricted
    cost_centers: frozenset[str]

    @property
    def restricted(self) -> bool:
        return bool(self.company_codes or self.cost_centers)


def get_scope(ctx: Context | None = None) -> Scope:
    return Scope(
        company_codes=_allowlist(ctx, "allowed-company-codes", "S4HC_ALLOWED_COMPANY_CODES", "company codes"),
        cost_centers=_allowlist(ctx, "allowed-cost-centers", "S4HC_ALLOWED_COST_CENTERS", "cost centers"),
    )


def enforce_company_code(ctx: Context | None, company_code: str | None) -> str | None:
    """Return the company code to query with. Raises if outside the allowlist.
    With an allowlist of exactly one code and no request value, that code is
    applied automatically; with several and no request value, the caller must
    also apply allowed_company_codes_for_filter()."""
    scope = get_scope(ctx)
    if not scope.company_codes:
        return company_code
    if company_code:
        if validate_id(company_code, "company_code") not in scope.company_codes:
            raise S4HCError(f"company_code {company_code!r} is outside this connection's allowed scope", "UNAUTHORIZED_SCOPE")
        return company_code
    if len(scope.company_codes) == 1:
        return next(iter(scope.company_codes))
    return None


def allowed_company_codes_for_filter(ctx: Context | None, company_code: str | None) -> list[str] | None:
    """List of company codes to OR into a filter when the request named none."""
    scope = get_scope(ctx)
    if company_code or not scope.company_codes:
        return None
    return sorted(scope.company_codes)


def enforce_cost_centers(ctx: Context | None, cost_centers: list[str] | None) -> list[str] | None:
    """Return the cost center list to query with (narrowed to the allowlist)."""
    scope = get_scope(ctx)
    if not scope.cost_centers:
        return cost_centers
    if not cost_centers:
        return sorted(scope.cost_centers)
    bad = [c for c in cost_centers if validate_id(c, "cost_center") not in scope.cost_centers]
    if bad:
        raise S4HCError(f"cost centers {bad} are outside this connection's allowed scope", "UNAUTHORIZED_SCOPE")
    return cost_centers


def scope_columns(ctx: Context | None, cc_key: str | None = "CostCenter", co_key: str | None = "CompanyCode") -> list[str]:
    """Columns a listing must select so filter_rows_to_scope can check every row."""
    scope = get_scope(ctx)
    cols = []
    if scope.company_codes and co_key:
        cols.append(co_key)
    if scope.cost_centers and cc_key:
        cols.append(cc_key)
    return cols


def filter_rows_to_scope(ctx: Context | None, rows: list[dict], cc_key: str | None = "CostCenter",
                         co_key: str | None = "CompanyCode") -> list[dict]:
    """Post-filter for entity sets where the allowlist cannot be pushed into
    $filter. Fails closed: a row missing a scoped column is dropped. Pass
    cc_key/co_key=None for an entity that has no such column at all."""
    scope = get_scope(ctx)
    if not scope.restricted:
        return rows
    out = []
    for r in rows:
        if scope.cost_centers and cc_key and str(r.get(cc_key, "")) not in scope.cost_centers:
            continue
        if scope.company_codes and co_key and str(r.get(co_key, "")) not in scope.company_codes:
            continue
        out.append(r)
    return out


class _TokenBucket:
    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._hits: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        return self.take() is not None

    def take(self) -> float | None:
        """Use one slot: its timestamp (to give back), or None when the bucket is full."""
        if self.per_minute <= 0:
            return 0.0
        now = time.monotonic()
        with self._lock:
            while self._hits and now - self._hits[0] > 60:
                self._hits.popleft()
            if len(self._hits) >= self.per_minute:
                return None
            self._hits.append(now)
            return now

    def give_back(self, slot: float) -> None:
        with self._lock:
            try:
                self._hits.remove(slot)
            except ValueError:
                pass


def allow_all(*buckets: _TokenBucket) -> bool:
    """One slot in every bucket, or none: a refused call uses up no budget anywhere."""
    taken: list[tuple[_TokenBucket, float]] = []
    for bucket in buckets:
        slot = bucket.take()
        if slot is None:
            for b, s in taken:
                b.give_back(s)
            return False
        taken.append((bucket, slot))
    return True


def _claimed(value: str | None) -> str | None:
    """A caller-sent header for the audit line: never taken as an identity, and kept to one short token
    so it cannot forge other fields of the line."""
    if not value:
        return None
    return "".join(c if c.isprintable() and not c.isspace() and c != "=" else "_" for c in value)[:64]


class AuditAndRateLimitMiddleware(Middleware):
    """Logs every tool call and rate-limits it.

    Trusted connections (the server's own env credentials, or credentials SAP has
    answered 2xx for) get S4HC_RATE_LIMIT_PER_MIN (120) each and share
    S4HC_RATE_LIMIT_GLOBAL_PER_MIN (600). Unverified connections get the same
    share S4HC_RATE_LIMIT_UNVERIFIED_PER_MIN (60), each with at most a quarter of
    it, in a separate bounded map: invented credentials can neither drain the
    trusted budget nor evict a trusted connection's bucket, and one unverified
    connection cannot use up the shared budget that every new tenant's first
    calls need."""

    MAX_BUCKETS = 1024

    def __init__(self) -> None:
        self.per_connection = int(os.getenv("S4HC_RATE_LIMIT_PER_MIN", "120"))
        self.global_bucket = _TokenBucket(int(os.getenv("S4HC_RATE_LIMIT_GLOBAL_PER_MIN", "600")))
        unverified = int(os.getenv("S4HC_RATE_LIMIT_UNVERIFIED_PER_MIN", "60"))
        self.unverified_bucket = _TokenBucket(unverified)
        share = max(1, unverified // 4)  # S4HC_RATE_LIMIT_PER_MIN=0 (unlimited) still leaves this share
        self.unverified_per_connection = ((min(self.per_connection, share) if self.per_connection > 0 else share)
                                          if unverified > 0 else self.per_connection)
        self._buckets: OrderedDict[str, _TokenBucket] = OrderedDict()
        self._unverified_buckets: OrderedDict[str, _TokenBucket] = OrderedDict()
        self._lock = threading.Lock()

    def _bucket(self, key: str, buckets: OrderedDict[str, _TokenBucket] | None = None) -> _TokenBucket:
        unverified = buckets is not None
        buckets = self._buckets if buckets is None else buckets
        with self._lock:
            b = buckets.get(key)
            if b is None:
                b = buckets[key] = _TokenBucket(self.unverified_per_connection if unverified else self.per_connection)
                while len(buckets) > self.MAX_BUCKETS:
                    buckets.popitem(last=False)
            else:
                buckets.move_to_end(key)
            return b

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        from .dependencies import caller_identity, rate_limit_key

        name = getattr(context.message, "name", "?")
        args = getattr(context.message, "arguments", None) or {}
        scope_args = {k: args[k] for k in SCOPE_ARG_KEYS if k in args and args[k] not in (None, [], "")}
        ctx = context.fastmcp_context
        named = args.get("tenant")
        tenant = _word(named) if named else "-"
        # user= is only ever a verified identity: the connector sign-in's email (a corporate address, an
        # operational reference), or a token's subject. Without one, what a client claims in a header is
        # logged apart as claimed_caller=, so it can never pass for a checked identity; with one, the header
        # (personal data) is not logged at all.
        # Off the event loop: checking the sign-in may fetch its keys, and choosing the client may read the
        # access file through Microsoft Graph; a slow answer must not stall every other caller.
        email = await anyio.to_thread.run_sync(tenants.caller_email, ctx)
        user, claimed = _audit_user(ctx, email, caller_identity)
        person = tenants.PERSON.set(email)
        person_token = tenants.PERSON_TOKEN.set("")  # filled below only for a client that propagates it
        chosen_token = None
        tag = "conn=- trusted=False"
        sap = "-"  # who reached SAP: "person" (their own sign-in, where it reaches) or "technical"
        outcome, t0 = "ok", time.monotonic()
        try:
            try:
                chosen = await anyio.to_thread.run_sync(
                    functools.partial(tenants.select, ctx, named, ask=name != "s4hc_health"))
            except tenants.TenantChoiceNeeded as exc:  # a read is answered: the user is asked, never guessed for
                outcome = "choose_tenant"
                return ToolResult(content=[TextContent(type="text", text=json.dumps(exc.answer))],
                                  structured_content=exc.answer)
            if chosen is not None:
                tenant = chosen.name
                sap = "person" if chosen.per_person and connector.on() else "technical"
                if chosen.user_destination and email:
                    tenants.PERSON_TOKEN.set(await anyio.to_thread.run_sync(tenants.caller_token, ctx))
            chosen_token = tenants.CURRENT.set(chosen)
            conn, trusted = rate_limit_key(ctx)
            if trusted:
                allowed = allow_all(self._bucket(conn), self.global_bucket)
            else:
                allowed = allow_all(self.unverified_bucket, self._bucket(conn, self._unverified_buckets))
            tag = f"conn={conn[:8]} trusted={trusted}"
            if not allowed:
                outcome = "rate_limited"
                raise S4HCError("Rate limit exceeded for this connection; retry in a minute", "SAP_RATE_LIMITED")
            if chosen is not None and sap == "person" and email and (
                    (chosen.personal_login and not personal_login.has_login(email, chosen))
                    or (chosen.signin and await anyio.to_thread.run_sync(person_signin.token_for, email, chosen)
                        is None)):
                # Not signed in to this client's S/4HANA yet: answered with their own link, nothing reaches SAP.
                answer = person_signin.needed(email, chosen)
                outcome = "sign_in_needed"
                return ToolResult(content=[TextContent(type="text", text=json.dumps(answer))],
                                  structured_content=answer)
            return await call_next(context)
        except S4HCError as exc:  # refused before the tool ran: which client, or the rate limit
            if outcome == "ok":
                outcome = f"failed ({exc.__class__.__name__})"
            if isinstance(exc, ToolError):
                raise
            raise CallRefused(exc) from exc
        except Exception as exc:
            if outcome == "ok":
                outcome = f"failed ({exc.__class__.__name__})"
            raise
        finally:
            try:
                (log.warning if outcome == "rate_limited" else log.info)(
                    "AUDIT user=%s tenant=%s tool=%s outcome=%s ms=%d sap=%s %s%s args=%s", user, tenant, name,
                    outcome, (time.monotonic() - t0) * 1000, sap, tag, f" claimed_caller={claimed}" if claimed else "",
                    scope_args)
            except Exception:  # noqa: BLE001 — the audit line never breaks the call
                log.warning("AUDIT line could not be written")
            if chosen_token is not None:
                tenants.CURRENT.reset(chosen_token)
            tenants.PERSON.reset(person)
            tenants.PERSON_TOKEN.reset(person_token)


class CallRefused(ToolError, S4HCError):
    """An S4HCError raised by the middleware, before the tool runs. FastMCP returns a ToolError to the client as
    the tool's error; any other exception raised in middleware reaches it as "Internal server error", without
    the reason or what to do about it. Still an S4HCError, with its code, for everything that catches those."""

    def __init__(self, error: S4HCError) -> None:
        RuntimeError.__init__(self, str(error))  # already "[CODE] message"
        self.code, self.retryable, self.log_level = error.code, error.retryable, logging.WARNING


def _word(value) -> str:
    """A short plain label from an argument for the audit line: never free text."""
    text = str(value or "").strip()
    return text[:40] if text and all(c.isalnum() or c in "-_ ." for c in text) else "?"


def _audit_user(ctx, email: str, caller_identity) -> tuple[str, str | None]:
    """(user=, claimed_caller=) for the audit line."""
    request = tenants._request(ctx)
    if request is None:
        return "local", None
    if email:
        return email, None
    if connector.on():
        return "not signed in", None
    caller = caller_identity(ctx)
    if caller:
        return caller, None
    return "not signed in", _claimed(request.headers.get("x-user-email") or request.headers.get("x-s4hc-user"))

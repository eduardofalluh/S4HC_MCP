"""Each person's own SAP user and password for a client reached through a shared BTP destination.

For a client set with S4HC_TENANT_<NAME>_PERSONAL_LOGIN=true and a DESTINATION (a private cloud or on-premise
system behind a Cloud Connector, where Basis offers a destination with one technical user but no principal
propagation): the destination is only the route (its host, the Cloud Connector proxy, sap-client). Every call
goes to SAP as the person using Claude, with the SAP user and password they typed on a one-time page. The
destination's own user is never sent.

1. A tool call by someone with no login kept for the client is answered "sign_in_needed" with a link
   (person_signin.needed); nothing reaches SAP.
2. The link goes through the connector's own sign-in first (person_signin.start / _checked_person): only the
   person it was made for gets the form, so a forwarded link is useless.
3. The form posts here with a sealed one-time state. One test logon through the route; the login is kept only
   when SAP accepts it. Tries are limited, because wrong passwords lock SAP users.

Logins are kept in this process only, encrypted with a key that never leaves it, per person and client. They
end after IDLE seconds unused, when SAP refuses them (401), when the client's destination changes, and on
restart. A password is never logged, never in a page, an answer or an error, and never asked for in chat.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
import re
import secrets
import threading
import time
from collections import OrderedDict, deque

import requests
from cryptography.fernet import Fernet, InvalidToken

from .errors import S4HCError

log = logging.getLogger("s4hc-mcp.signin")

IDLE = 12 * 3600  # a login unused this long is dropped
TRIES = 5  # wrong or right, per person and client
TRIES_WINDOW = 900
MAX_LOGINS = 4096
MAX_FORM_BYTES = 4096
HTTP_TIMEOUT = 30
FORM_PATH = "/signin/password"
TEST_PATH = "/sap/bc/adt/discovery"  # needs a logon; a user without ADT rights gets 403, still a valid logon
_SAP_USER = re.compile(r"^[A-Za-z0-9_.@/-]{1,40}$")

_BOX = Fernet(Fernet.generate_key())  # this process only
_KEY = secrets.token_bytes(32)
_LOGINS: OrderedDict[str, dict] = OrderedDict()
_TRIES: dict[str, deque] = {}
_LOCK = threading.Lock()


def _now() -> float:
    return time.time()


def _store_key(email: str, tenant_name: str) -> str:
    return hmac.new(_KEY, f"{email}\0{tenant_name}".encode(), hashlib.sha256).hexdigest()


def _get(email: str, tenant) -> dict | None:
    key = _store_key(email, tenant.name)
    with _LOCK:
        rec = _LOGINS.get(key)
        if rec is None:
            return None
        if rec["for"] != tenant.destination or rec["last"] + IDLE <= _now():
            del _LOGINS[key]
            return None
        rec["last"] = _now()
        _LOGINS.move_to_end(key)
        return rec


def has_login(email: str, tenant) -> bool:
    return bool(email) and _get(email, tenant) is not None


def _keep(email: str, tenant, user: str, password: str) -> None:
    sealed = _BOX.encrypt(f"{user}\0{password}".encode())
    key = _store_key(email, tenant.name)
    with _LOCK:
        _LOGINS[key] = {"for": tenant.destination, "sealed": sealed, "last": _now()}
        _LOGINS.move_to_end(key)
        while len(_LOGINS) > MAX_LOGINS:
            _LOGINS.popitem(last=False)


def forget(email: str, tenant_name: str) -> None:
    with _LOCK:
        _LOGINS.pop(_store_key(email, tenant_name), None)


def basic_header(email: str, tenant) -> dict[str, str]:
    """The person's own credentials for a request to the client's SAP."""
    rec = _get(email, tenant)
    if rec is None:
        raise S4HCError(f"Your SAP login for {tenant.name} has ended: call again to get a new link to enter it.",
                        "SAP_UNAUTHORIZED")
    try:
        raw = _BOX.decrypt(rec["sealed"])
    except InvalidToken:  # cannot happen with this process's key; never send anything else
        forget(email, tenant.name)
        raise S4HCError(f"Your SAP login for {tenant.name} could not be read: call again.", "SAP_UNAUTHORIZED")
    return {"Authorization": "Basic " + base64.b64encode(raw.replace(b"\0", b":", 1)).decode()}


def _try_allowed(email: str, tenant_name: str) -> bool:
    key = _store_key(email, tenant_name)
    now = _now()
    with _LOCK:
        q = _TRIES.setdefault(key, deque())
        while q and q[0] + TRIES_WINDOW <= now:
            q.popleft()
        if len(q) >= TRIES:
            return False
        q.append(now)
        if len(_TRIES) > MAX_LOGINS:
            for k in [k for k, v in _TRIES.items() if not v]:
                del _TRIES[k]
        return True


def route_headers(target) -> dict[str, str]:
    """A destination lookup's route headers (Cloud Connector proxy, location, sap-client), without any
    credential of the destination's own."""
    h = {k: v for k, v in target.headers.items() if k.lower() not in ("authorization", "x-sap-security-session")}
    if target.sap_client:
        h["sap-client"] = target.sap_client
    return h


def _test_logon(tenant, user: str, password: str) -> int:
    """One logon through the client's route with the person's credentials: SAP's HTTP status."""
    from . import sap_auth

    target = sap_auth.destination_service().resolve(tenant.destination)
    session = requests.Session()
    session.trust_env = False  # never the environment's proxy, never ~/.netrc
    if target.proxy_url:
        session.proxies = {"http": target.proxy_url, "https": target.proxy_url}
    try:
        r = session.get(target.base_url.rstrip("/") + TEST_PATH, auth=(user, password), timeout=HTTP_TIMEOUT,
                        allow_redirects=False, headers={**route_headers(target), "Accept": "application/atomsvc+xml"})
    except requests.RequestException as exc:
        raise S4HCError(f"{tenant.name}'s SAP could not be reached ({type(exc).__name__})", "SAP_UNAVAILABLE") from exc
    finally:
        session.close()
    return r.status_code


# ------------------------------------------------------------------ the form

def form(email: str, tenant, error: str = "") -> tuple[int, str, None]:
    """The page with the login form, for a person the connector's sign-in has just checked."""
    from . import person_signin

    state = person_signin._seal("pw", e=email, t=tenant.name, n=secrets.token_urlsafe(16))
    note = f"<p><strong>{html.escape(error)}</strong></p>" if error else ""
    name = html.escape(tenant.name)
    page = (f"<!doctype html><html><head><meta charset='utf-8'><title>Your SAP login for {name}</title></head><body>"
            f"<h1>Your SAP login for {name}</h1>{note}"
            f"<p>Claude works in {name}'s SAP as you: enter your own SAP user and password for that system. "
            "They go to this connector only, are kept in memory for this connector's session, and are never shown "
            "to Claude.</p>"
            f"<form method='post' action='{FORM_PATH}'>"
            f"<input type='hidden' name='state' value='{html.escape(state, quote=True)}'>"
            "<p><label>SAP user <input name='user' autocomplete='username' required maxlength='40'></label></p>"
            "<p><label>Password <input name='password' type='password' autocomplete='current-password' required "
            "maxlength='256'></label></p><p><button type='submit'>Sign in</button></p></form>"
            f"<p>Wrong passwords count toward locking your SAP user: after {TRIES} tries this page waits "
            f"{TRIES_WINDOW // 60} minutes.</p></body></html>")
    return 200, page, None


def submit(fields: dict, origin: str, fetch_site: str = "") -> tuple[int, str, str | None]:
    """The form's POST. Every answer is a page; the password never appears in one, or in a log."""
    from . import person_signin, tenants

    try:
        own = person_signin.mcp_base()
    except S4HCError:
        return person_signin._page(500, "Signing in isn't available", "Tell the connector's admins: set "
                                   "S4HC_PUBLIC_URL.")
    # The browser says where the POST came from: its Origin, or (when a page's referrer policy made that "null")
    # Sec-Fetch-Site, a header no page script can set.
    same = origin.rstrip("/") == re.sub(r"^(https?://[^/]+).*$", r"\1", own) or (
        origin in ("", "null") and fetch_site == "same-origin")
    if not same:
        return person_signin._page(403, "Not accepted", "This form only works on the page Claude's link opened.")
    d = person_signin._open(str(fields.get("state") or ""), "pw", person_signin.STATE_TTL)
    if d is None or person_signin._is_used(str(d.get("n"))):
        return person_signin._page(400, *person_signin._EXPIRED)
    t = tenants.configured().get(str(d.get("t") or ""))
    if t is None or not t.personal_login or t.missing:
        return person_signin._page(400, "This client isn't set up for your own SAP login", "Tell the connector's "
                                   "admins.")
    email = str(d["e"])
    if not tenants.allows(t, email):
        person_signin._audit(email, t.name, "refused (no longer allowed on this client)")
        return person_signin._page(403, "Access not granted", f"You may not use {t.name}'s SAP on this connector.")
    if not person_signin._use(str(d["n"])):
        return person_signin._page(400, *person_signin._EXPIRED)
    user, password = str(fields.get("user") or "").strip(), str(fields.get("password") or "")
    if not _SAP_USER.match(user) or not 0 < len(password) <= 256:
        return form(email, t, "Enter your SAP user and password.")
    if not _try_allowed(email, t.name):
        person_signin._audit(email, t.name, "refused (too many login tries)")
        return person_signin._page(429, "Too many tries", f"Wait {TRIES_WINDOW // 60} minutes, then ask Claude "
                                   "again for a new link. If you forgot your password, reset it in SAP first.")
    try:
        status = _test_logon(t, user.upper(), password)
    except S4HCError as exc:
        log.warning("Testing a personal SAP login for %s failed: %s", t.name, exc.code)
        return person_signin._page(502, "Not signed in", f"{t.name}'s SAP could not be reached. Try again later "
                                   "with a new link from Claude.")
    if status == 401:
        person_signin._audit(email, t.name, "refused (SAP user or password)")
        return form(email, t, f"{t.name}'s SAP refused that user or password. Check both: repeated wrong "
                    "passwords lock your SAP user.")
    if status not in (200, 403):
        person_signin._audit(email, t.name, f"failed (HTTP {status})")
        return person_signin._page(502, "Not signed in", f"{t.name}'s SAP answered HTTP {status}. Try again later "
                                   "with a new link from Claude.")
    _keep(email, t, user.upper(), password)
    person_signin._audit(email, t.name, "signed in (own SAP user)")
    lines = [f"Claude now works in {t.name}'s SAP as {user.upper()}. Go back to Claude and ask again."]
    if status == 403:
        lines.append("Your SAP user has no ABAP Development Tools authorization: SAP will refuse the ABAP tools "
                     "until its administrator grants it.")
    return person_signin._page(200, f"Signed in to {t.name}'s SAP", *lines)

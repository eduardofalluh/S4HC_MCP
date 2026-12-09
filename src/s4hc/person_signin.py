"""Each person signs in to a client's own SAP S/4HANA Cloud, through the Claude connector.

A client set with S4HC_TENANT_<NAME>_SIGNIN_CLIENT_ID (an OAuth 2.0 public client of its S/4HANA, whose
Communication System has this server's return address <connector>/signin/callback) is read as the person
using Claude wherever S/4HANA lets a person's sign-in in: the services of an arrangement whose scenario allows
OAuth 2.0 (SAP_COM_0241: journal entry items, G/L accounts, G/L line items), named by its scopes
(S4HC_TENANT_<NAME>_SIGNIN_SCOPES). The services only a communication user may read (SAP_COM_0087: cost and
profit center masters, plan data) are still read with the client's communication user. Proven on a tenant
with the MCP's user_token mode (docs/AUTHENTICATION.md).

1. A tool call for such a client by someone not signed in to it yet is answered "sign_in_needed" with a link;
   nothing reaches SAP.
2. The link is sealed (the person, the client, a nonce) and works for 10 minutes, once. It first goes through
   the connector's own sign-in (its XSUAA instance, normally without a prompt): only the person it was made
   for goes on, so a forwarded or copied link signs nobody in.
3. Then the client's S/4HANA sign-in, with PKCE; S/4HANA sends the person back with a code, exchanged for
   their token as a public client (no secret).

Tokens are kept in this process only, per person and client, renewed with S/4HANA's refresh token when it gave
one, and never logged or shown: the app runs as one instance, and people sign in again after a restart. A sign-in
that S/4HANA refuses later (401) is forgotten, and the next call answers "sign_in_needed" again.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import secrets
import threading
import time
from collections import OrderedDict
from urllib.parse import parse_qs, urlencode

import requests
from cryptography.fernet import Fernet, InvalidToken

from . import connector
from .errors import S4HCError

log = logging.getLogger("s4hc-mcp.signin")
audit_log = logging.getLogger("s4hc-mcp.audit")

LINK_TTL = 600  # a sign-in link works for 10 minutes
STATE_TTL = 900  # time to finish a sign-in once started
RENEW_EARLY = 60  # renew a token this long before it runs out
HTTP_TIMEOUT = 30
MAX_SIGNINS = 4096
CALLBACK = "/signin/callback"
# same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on the login form's POST, which the
# Origin check refuses; same-origin still sends nothing to another site.
PAGE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; form-action 'self'"}

_BOX = Fernet(Fernet.generate_key())  # seals links and sign-ins in progress; this process only
_KEY = secrets.token_bytes(32)  # keys the store, so a key never reveals the person
_SIGNINS: OrderedDict[str, dict] = OrderedDict()
_USED: dict[str, float] = {}  # nonces of links and sign-ins already used, until they could no longer be opened
_RENEWING: dict[str, threading.Lock] = {}
_LOCK = threading.Lock()


def _now() -> float:
    return time.time()


# ------------------------------------------------------------------ the sign-ins kept

def _store_key(email: str, tenant_name: str) -> str:
    return hmac.new(_KEY, f"{email}\0{tenant_name}".encode(), hashlib.sha256).hexdigest()


def _made_for(tenant) -> list[str]:
    """What a sign-in belongs to: if the client's system, sign-in client or scopes change, people sign in again."""
    return [tenant.base_url, tenant.signin_client_id, tenant.signin_token_url, *sorted(tenant.signin_scopes)]


def _keep(key: str, tenant, body: dict, refresh: str | None = None) -> None:
    try:
        expires_in = float(body.get("expires_in") or 3600)
    except (TypeError, ValueError):
        expires_in = 3600.0
    record = {"for": _made_for(tenant), "access": str(body["access_token"]),
              "refresh": str(body.get("refresh_token") or refresh or "") or None,
              "expires": _now() + max(expires_in, 1.0)}
    with _LOCK:
        _SIGNINS[key] = record
        _SIGNINS.move_to_end(key)
        while len(_SIGNINS) > MAX_SIGNINS:
            old, _ = _SIGNINS.popitem(last=False)
            _RENEWING.pop(old, None)


def forget(email: str, tenant_name: str) -> None:
    key = _store_key(email, tenant_name)
    with _LOCK:
        _SIGNINS.pop(key, None)
        _RENEWING.pop(key, None)


def signed_in(email: str, tenant) -> bool:
    """Whether the person has a sign-in to the client (it may still need renewing). No network."""
    with _LOCK:
        record = _SIGNINS.get(_store_key(email, tenant.name))
    return record is not None and record["for"] == _made_for(tenant)


def token_for(email: str, tenant) -> str | None:
    """The person's own S/4HANA token for the client, renewed when it runs out; None when they must sign in.
    Raises (SAP_UNAVAILABLE) when S/4HANA can't be reached to renew it: the sign-in is kept."""
    key = _store_key(email, tenant.name)
    with _LOCK:
        record = _SIGNINS.get(key)
    if record is None or record["for"] != _made_for(tenant):
        return None
    if record["expires"] > _now() + RENEW_EARLY:
        return record["access"]
    if not record["refresh"]:
        forget(email, tenant.name)
        return None
    with _LOCK:
        renewing = _RENEWING.setdefault(key, threading.Lock())
    with renewing:  # one renewal per sign-in at a time; the others use its result
        with _LOCK:
            record = _SIGNINS.get(key)
        if record is None or record["for"] != _made_for(tenant):
            return None
        if record["expires"] > _now() + RENEW_EARLY:
            return record["access"]
        try:
            body = _token(tenant.signin_token_url, {"grant_type": "refresh_token", "refresh_token": record["refresh"],
                                                    "client_id": tenant.signin_client_id},
                          f"{tenant.name}'s S/4HANA sign-in")
        except S4HCError as exc:
            if exc.code == "SAP_UNAVAILABLE":
                raise
            log.info("Renewing a sign-in to %s's S/4HANA was refused; the person signs in again", tenant.name)
            forget(email, tenant.name)
            return None
        _keep(key, tenant, body, record["refresh"])
        return str(body["access_token"])


def headers(email: str, tenant) -> dict[str, str]:
    """The person's credentials for a request to the services their sign-in covers."""
    token = token_for(email, tenant)
    if token is None:
        raise S4HCError(f"Your sign-in to {tenant.name}'s SAP S/4HANA Cloud has ended: call again to get a new "
                        "sign-in link.", "SAP_UNAUTHORIZED")
    return {"Authorization": f"Bearer {token}"}


def _token(url: str, form: dict, what: str, auth: tuple[str, str] | None = None) -> dict:
    """POST to an OAuth token endpoint. Errors say what happened, never echo a code or a token."""
    try:
        resp = requests.post(url, data=form, auth=auth, timeout=HTTP_TIMEOUT, allow_redirects=False,
                             headers={"Accept": "application/json"})
    except requests.RequestException as exc:
        raise S4HCError(f"{what} could not be reached ({type(exc).__name__})", "SAP_UNAVAILABLE") from exc
    try:
        body = resp.json()
    except ValueError:
        body = {}
    if resp.status_code == 429 or resp.status_code >= 500:
        raise S4HCError(f"{what} is busy or down (HTTP {resp.status_code})", "SAP_UNAVAILABLE")
    if resp.status_code != 200 or not isinstance(body, dict) or not body.get("access_token"):
        reason = (body.get("error_description") or body.get("error")) if isinstance(body, dict) else None
        raise S4HCError(f"{what} refused (HTTP {resp.status_code}" + (f": {str(reason)[:200]}" if reason else "")
                        + ")", "SAP_UNAUTHORIZED")
    return body


# ------------------------------------------------------------------ the link Claude shows

def mcp_base() -> str:
    """This server's public address (no /mcp): where the sign-in pages are and S/4HANA sends people back. From
    the configuration only (S4HC_PUBLIC_URL or the app's one route), never a request header: an address taken
    from a header could send a sign-in elsewhere. Raises when the configuration doesn't settle it."""
    url = connector.configured_mcp_url()
    if not url:
        raise S4HCError("Signing in to a client's SAP needs this server's address: set S4HC_PUBLIC_URL (the app "
                        "has no single route).", "NOT_CONFIGURED")
    return url[: -len("/mcp")] if url.endswith("/mcp") else url


def _seal(kind: str, **data) -> str:
    return _BOX.encrypt(json.dumps({"k": kind, **data}).encode()).decode()


def _open(sealed: str, kind: str, ttl: int) -> dict | None:
    try:
        data = json.loads(_BOX.decrypt_at_time(str(sealed or "").encode(), ttl, int(_now())))
    except (InvalidToken, ValueError, TypeError):
        return None
    return data if isinstance(data, dict) and data.get("k") == kind else None


def _is_used(nonce: str) -> bool:
    with _LOCK:
        until = _USED.get(nonce)
    return until is not None and until > _now()


def _use(nonce: str) -> bool:
    """Marks a link or sign-in as used; False when it already was (once only)."""
    now = _now()
    with _LOCK:
        for n, until in list(_USED.items()):
            if until <= now:
                del _USED[n]
        if nonce in _USED:
            return False
        _USED[nonce] = now + LINK_TTL + STATE_TTL
        return True


def needed(email: str, tenant) -> dict:
    """The answer to a tool call by someone not signed in to the client yet: a link only they can complete."""
    link = f"{mcp_base()}/signin/start/{_seal('link', e=email, t=tenant.name, n=secrets.token_urlsafe(16))}"
    if getattr(tenant, "personal_login", False):
        return {
            "status": "sign_in_needed",
            "Tenant": tenant.name,
            "Sign In Link": link,
            "message": (f"{tenant.name}'s SAP is used with each person's own SAP user. Give the user this link: "
                        f"they enter their SAP user and password on that page (it works for {LINK_TTL // 60} "
                        "minutes, once, and only for them), then call again with the same tenant. Don't open it "
                        "yourself, and never ask for their SAP password in the chat."),
        }
    return {
        "status": "sign_in_needed",
        "Tenant": tenant.name,
        "Sign In Link": link,
        "message": (f"{tenant.name}'s SAP S/4HANA Cloud is read with each person's own SAP account. Give the user "
                    f"this link to sign in there (it works for {LINK_TTL // 60} minutes, once, and only for them), "
                    "then call again with the same tenant. Don't open it yourself, and never ask for their SAP "
                    "password."),
    }


# ------------------------------------------------------------------ the pages

def _tenant(name):
    from . import tenants

    t = tenants.configured().get(str(name or ""))
    return t if t is not None and (t.signin_client_id or t.personal_login) and not t.missing else None


def _verifier() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def _page(status: int, title: str, *lines: str) -> tuple[int, str, None]:
    body = "".join(f"<p>{html.escape(line)}</p>" for line in lines)
    return status, (f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title></head>"
                    f"<body><h1>{html.escape(title)}</h1>{body}</body></html>"), None


def _redirect(url: str) -> tuple[int, str, str]:
    return 302, "", url


def _audit(email: str, tenant: str, outcome: str) -> None:
    audit_log.info("AUDIT user=%s tenant=%s tool=signin outcome=%s", email or "?", tenant or "-", outcome)


_EXPIRED = ("This sign-in link doesn't work any more",
            f"Each link works for {LINK_TTL // 60} minutes, once. Go back to Claude and ask again for a new one.")


def start(sealed: str) -> tuple[int, str, str | None]:
    """The link Claude showed: first the connector's own sign-in, to see who opened it."""
    d = _open(sealed, "link", LINK_TTL)
    if d is None or _is_used(str(d.get("n"))):
        return _page(400, *_EXPIRED)
    if _tenant(d.get("t")) is None:
        return _page(400, "This client isn't set up for signing in", "Tell the connector's admins.")
    own = connector.signin()
    verifier, challenge = _verifier()
    try:
        redirect_uri = mcp_base() + CALLBACK
    except S4HCError:
        return _page(500, "Signing in isn't available", "Tell the connector's admins: set S4HC_PUBLIC_URL.")
    state = _seal("who", e=d["e"], t=d["t"], n=d["n"], v=verifier, r=redirect_uri)
    return _redirect(f"{own['url']}/oauth/authorize?" + urlencode({
        "response_type": "code", "client_id": own["clientid"], "redirect_uri": redirect_uri,
        "scope": " ".join(connector.scopes(own)), "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256"}))


def callback(params: dict) -> tuple[int, str, str | None]:
    """Where the connector's sign-in, then the client's S/4HANA, send the person back."""
    state = str(params.get("state") or "")
    who = _open(state, "who", STATE_TTL)
    if who is not None:
        return _checked_person(who, params)
    sap = _open(state, "sap", STATE_TTL)
    if sap is not None:
        return _signed_in_to_sap(sap, params)
    return _page(400, *_EXPIRED)


def _checked_person(d: dict, params: dict) -> tuple[int, str, str | None]:
    from . import tenants

    t = _tenant(d["t"])
    if t is None or _is_used(str(d["n"])):
        return _page(400, *_EXPIRED)
    if params.get("error") or not params.get("code"):
        _audit(d["e"], d["t"], "refused (connector sign-in)")
        return _page(403, "Not signed in", "The connector's sign-in didn't sign you in. Go back to Claude and ask "
                     "again for a new link.")
    own = connector.signin()
    secret = connector.signin_secret()
    if not secret:
        log.error("The connector's binding has no client secret: set credential-types binding-secret")
        return _page(500, "Signing in isn't available", "Tell the connector's admins: its sign-in has no client "
                     "secret.")
    try:
        body = _token(f"{own['url']}/oauth/token", {"grant_type": "authorization_code", "code": str(params["code"]),
                                                    "redirect_uri": d["r"], "code_verifier": d["v"]},
                      "The connector's sign-in", auth=(own["clientid"], secret))
    except S4HCError as exc:
        log.warning("Checking who opened a sign-in link failed: %s", exc.code)
        return _page(502, "Not signed in", "The connector's sign-in didn't finish. Go back to Claude and ask again "
                     "for a new link.")
    claims = connector.verified_person(str(body["access_token"]))
    if claims is None:
        _audit(d["e"], d["t"], "refused (not allowed on the connector)")
        return _page(403, "Access not granted", "You may not use the SAP S/4HANA Cloud connector: ask its admins "
                     "for the role collection S4 MCP Claude.")
    if connector.person_email(claims) != d["e"]:
        _audit(d["e"], d["t"], "refused (the link was opened by someone else)")
        return _page(403, "This link isn't yours",
                     "This sign-in link was made for someone else, so it doesn't sign you in. Ask Claude for your "
                     "own link.")
    if not tenants.allows(t, d["e"]):
        _audit(d["e"], t.name, "refused (no longer allowed on this client)")
        return _page(403, "Access not granted", f"You may not use {t.name}'s SAP S/4HANA Cloud on this connector.")
    if not _use(str(d["n"])):
        return _page(400, *_EXPIRED)
    if t.personal_login:  # the person's own SAP user and password, on a form only they reached
        from . import personal_login
        return personal_login.form(d["e"], t)
    verifier, challenge = _verifier()
    state = _seal("sap", e=d["e"], t=t.name, n=secrets.token_urlsafe(16), v=verifier, r=d["r"])
    return _redirect(t.signin_authorize_url + "?" + urlencode({
        "response_type": "code", "client_id": t.signin_client_id, "redirect_uri": d["r"],
        "scope": " ".join(t.signin_scopes), "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256"}))


def _signed_in_to_sap(d: dict, params: dict) -> tuple[int, str, str | None]:
    t = _tenant(d["t"])
    if t is None or _is_used(str(d["n"])):
        return _page(400, *_EXPIRED)
    if params.get("error") or not params.get("code"):
        said = str(params.get("error_description") or params.get("error") or "")[:200]
        _audit(d["e"], t.name, "refused (S/4HANA sign-in)")
        return _page(403, "Access not granted", f"{t.name}'s SAP didn't sign you in"
                     + (f": {said}" if said else "") + ".",
                     f"If you should have access to {t.name}'s SAP S/4HANA Cloud, ask its SAP administrator.")
    if not _use(str(d["n"])):
        return _page(400, *_EXPIRED)
    try:
        body = _token(t.signin_token_url, {"grant_type": "authorization_code", "code": str(params["code"]),
                                           "redirect_uri": d["r"], "client_id": t.signin_client_id,
                                           "code_verifier": d["v"]}, f"{t.name}'s S/4HANA sign-in")
    except S4HCError as exc:
        log.warning("Finishing a sign-in to %s's S/4HANA failed: %s", t.name, exc.code)
        _audit(d["e"], t.name, f"failed ({exc.code})")
        return _page(502, "Not signed in", f"{t.name}'s SAP didn't finish the sign-in. Go back to Claude and ask "
                     "again for a new link.")
    granted = body.get("scope")
    if isinstance(granted, str) and not set(granted.split()) & set(t.signin_scopes):
        _audit(d["e"], t.name, "refused (no permission for these services)")
        return _page(403, "Access not granted",
                     f"You signed in to {t.name}'s SAP, but your SAP user may not read the services this connector "
                     f"uses. Ask {t.name}'s SAP administrator for the business role, then ask Claude again.")
    _keep(_store_key(d["e"], t.name), t, body)
    _audit(d["e"], t.name, "signed in")
    return _page(200, f"Signed in to {t.name}'s SAP S/4HANA Cloud",
                 "You are signed in with your own SAP account. Go back to Claude and ask again.")


async def _form_body(scope, receive, limit: int) -> dict | None:
    """A small url-encoded form body, or None (wrong type, too large)."""
    headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
    if headers.get("content-type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
        return None
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if len(body) > limit:
            return None
        if not message.get("more_body"):
            break
    return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), max_num_fields=8).items() if v}


async def answer(scope, receive=None) -> object:
    """The ASGI answer for /signin/*, served by the connector's gate (connector.py)."""
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import HTMLResponse, RedirectResponse, Response

    from . import personal_login

    path = scope.get("path", "")
    method = scope.get("method")
    if path.rstrip("/") == personal_login.FORM_PATH:
        if method != "POST" or receive is None:
            return Response(status_code=405, headers={"Allow": "POST", **PAGE_HEADERS})
        try:
            fields = await _form_body(scope, receive, personal_login.MAX_FORM_BYTES)
        except ValueError:
            fields = None
        if fields is None:
            status, page, location = _page(400, "Not accepted", "Send the form from the page Claude's link opened.")
        else:
            sent = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            status, page, location = await run_in_threadpool(personal_login.submit, fields, sent.get("origin", ""),
                                                             sent.get("sec-fetch-site", ""))
        return HTMLResponse(page, status_code=status, headers=PAGE_HEADERS)
    if method not in ("GET", "HEAD"):
        return Response(status_code=405, headers={"Allow": "GET", **PAGE_HEADERS})
    if path.startswith("/signin/start/"):
        status, page, location = await run_in_threadpool(start, path[len("/signin/start/"):])
    elif path.rstrip("/") == CALLBACK:
        query = {k: v[0] for k, v in parse_qs(scope.get("query_string", b"").decode("latin-1")).items() if v}
        status, page, location = await run_in_threadpool(callback, query)
    else:
        status, page, location = _page(404, "Not found")
    if location:
        return RedirectResponse(location, status_code=status, headers=PAGE_HEADERS)
    return HTMLResponse(page, status_code=status, headers=PAGE_HEADERS)

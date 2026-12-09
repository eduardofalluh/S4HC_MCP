"""The Claude connector's own sign-in on SAP BTP (on only when S4HC_SIGNIN_INSTANCE is set).

claude.ai signs each person in once, at an XSUAA instance that exists just for this
connector (deploy/btp/xs-security-claude.json), with their normal company login. That
instance is found by its exact name in the app's bindings (VCAP_SERVICES), never by
scanning, and this server checks every token itself: signature against the instance's
published keys, issuer, the connector as audience, expiry, a person (not a technical
client) and the connector's scope "<xsappname>.Claude", which the role collection
"S4 MCP Claude" gives. S4HC_CONNECTOR_USERS (emails and / or @domains, e.g.
@syntax.com) lets people in without the role collection, but only when they signed in
with the company login: SAP's public login ("sap.default"), where anyone can register,
never stands in for the role.

On /mcp a request without such a token gets 401 with where to sign in (RFC 9728), and a
signed-in person without the role 403. No other credential gets in: not an API key, not
x-s4hc-* headers, not the server's own communication user. Which client's S/4HANA a
person may open is decided per call by tenants.py. The gate also serves /signin/*, where
a person signs in to a client's own S/4HANA in their browser (person_signin.py).

The design follows CALM_MCP (src/calm/tenants.py, src/calm/oauth.py), live with Claude.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import time

import jwt
import requests

log = logging.getLogger("s4hc-mcp.connector")

KEYS_TTL = 3600.0
REFETCH_AFTER = 60.0  # an unknown key id refetches the sign-in's keys at most once a minute
_KEYS: dict[str, tuple[float, dict]] = {}


def signin() -> dict | None:
    """The connector's sign-in: the XSUAA instance named in S4HC_SIGNIN_INSTANCE, bound to this app.
    None when the setting is empty (every other deployment). Raises when it is set but the instance
    isn't bound exactly once or isn't an XSUAA instance: the server then refuses to start."""
    return _signin(os.getenv("S4HC_SIGNIN_INSTANCE", "").strip(), os.getenv("VCAP_SERVICES") or "")


def _credentials(name: str, services_json: str) -> dict:
    try:
        services = json.loads(services_json or "{}")
    except ValueError:
        services = {}
    found = [s for group in (services.values() if isinstance(services, dict) else ()) if isinstance(group, list)
             for s in group if isinstance(s, dict) and s.get("name") == name]
    if len(found) != 1:
        raise RuntimeError(f"S4HC_SIGNIN_INSTANCE is {name}, but that service instance is "
                           f"{'not bound to this app' if not found else 'bound more than once'}.")
    return found[0].get("credentials") or {}


@functools.lru_cache(maxsize=8)
def _signin(name: str, services_json: str) -> dict | None:
    if not name:
        return None
    c = _credentials(name, services_json)
    url, xsappname, clientid = str(c.get("url") or "").rstrip("/"), c.get("xsappname"), c.get("clientid")
    if not (url.startswith("https://") and xsappname and clientid):
        raise RuntimeError(f"The binding of {name} has no url / xsappname / clientid: is it an XSUAA instance?")
    return {"url": url, "issuer": f"{url}/oauth/token", "xsappname": str(xsappname), "clientid": str(clientid),
            "scope": f"{xsappname}.Claude"}


def signin_secret() -> str:
    """The connector's own client secret (credential type binding-secret), to check who opens a person's
    sign-in link to a client's S/4HANA (person_signin.py). Read from the binding when needed, never kept."""
    name = os.getenv("S4HC_SIGNIN_INSTANCE", "").strip()
    if not name:
        return ""
    try:
        return str(_credentials(name, os.getenv("VCAP_SERVICES") or "").get("clientsecret") or "")
    except RuntimeError:
        return ""


def on() -> bool:
    """Whether this deployment is the Claude connector. Never raises (server.py checks the binding at start)."""
    try:
        return signin() is not None
    except RuntimeError:
        return True  # misbound: still the connector, so nothing else may get in


def connector_users() -> tuple[str, ...]:
    """S4HC_CONNECTOR_USERS: emails and / or @domains who may use the connector without its role collection."""
    return tuple(a.lower() for a in re.split(r"[\s,;]+", os.getenv("S4HC_CONNECTOR_USERS", "")) if a)


def person_email(claims: dict) -> str:
    return str(claims.get("email") or claims.get("user_name") or "").strip().lower()


def on_list(email: str, entries) -> bool:
    """An email on a list of emails and / or @domains."""
    return bool(email) and any(email == a or (a.startswith("@") and email.endswith(a)) for a in entries)


def _connector_user(claims: dict) -> bool:
    return claims.get("origin") != "sap.default" and on_list(person_email(claims), connector_users())


def scopes(own: dict) -> list[str]:
    """What Claude asks the sign-in for: always the connector's scope and openid. With no scope listed,
    Claude asks for the sign-in's whole list, which the connector's client may not request, and every
    Connect fails (seen on CALM, 2026-12-02); openid, which everyone has, still gets a token for someone
    without the role, who is then let in by S4HC_CONNECTOR_USERS or refused with 403."""
    return [own["scope"], "openid"]


def _fetch_jwks(base: str) -> dict:
    resp = requests.get(f"{base}/token_keys", headers={"Accept": "application/json"}, timeout=10)
    resp.raise_for_status()
    return resp.json()


def _signing_key(base: str, kid: str | None):
    now = time.monotonic()
    fetched, keys = _KEYS.get(base, (None, {}))
    if fetched is None or now - fetched > KEYS_TTL or (kid not in keys and now - fetched > REFETCH_AFTER):
        try:
            keys = {k.get("kid"): jwt.PyJWK(k) for k in _fetch_jwks(base).get("keys", []) if k.get("kty") == "RSA"}
        except Exception as exc:  # noqa: BLE001 — no keys: nobody is verified
            log.warning("Could not read the sign-in's keys from %s: %s", base, type(exc).__name__)
        _KEYS[base] = (now, keys)  # what we have; not asked again within a minute
    if kid in keys:
        return keys[kid]
    return next(iter(keys.values())) if kid is None and len(keys) == 1 else None


def _for_connector(claims: dict, own: dict) -> bool:
    """Issued for the connector: its app or client in aud, or issued to its client (cid / azp). XSUAA derives
    aud from a token's scopes, so someone without the role (let in by S4HC_CONNECTOR_USERS) can get a token
    whose aud names neither."""
    aud = claims.get("aud") or []
    aud = {aud} if isinstance(aud, str) else set(aud)
    return bool(aud & {own["xsappname"], own["clientid"]}) or own["clientid"] in (claims.get("cid"), claims.get("azp"))


def _refused(reason: str) -> None:
    """Says why a sign-in was refused (never the token or who), so a failed Connect can be traced."""
    log.warning("Connector sign-in refused: %s", reason)
    return None


def verified_person(token: str | None, require_role: bool = True) -> dict | None:
    """The claims of a person's connector sign-in, once verified here; None otherwise. With require_role,
    also their right to use the connector: its scope, or S4HC_CONNECTOR_USERS with the company login."""
    try:
        own = signin()
    except RuntimeError:
        return None
    if not token or own is None:
        return None
    try:
        iss = jwt.decode(token, options={"verify_signature": False}).get("iss")
        kid = jwt.get_unverified_header(token).get("kid")
    except jwt.PyJWTError:
        return _refused("not a JWT")
    if iss != own["issuer"]:
        return _refused("issued by another sign-in service")
    key = _signing_key(own["url"], kid)
    if key is None:
        return _refused("no matching signing key")
    try:
        claims = jwt.decode(token, key.key, algorithms=["RS256"], issuer=own["issuer"], leeway=30,
                            options={"verify_aud": False, "require": ["exp", "iss"]})
    except jwt.PyJWTError as exc:
        return _refused(type(exc).__name__)
    if not _for_connector(claims, own):
        return _refused("issued for another client")
    if claims.get("grant_type") in (None, "", "client_credentials") or not claims.get("user_name"):
        return _refused("not a person's sign-in")
    if not person_email(claims):
        return _refused("no email or user name")
    if require_role and own["scope"] not in (claims.get("scope") or []) and not _connector_user(claims):
        return None
    return claims


def bearer(headers) -> str:
    scheme, _, token = (headers.get("authorization") or "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def public_mcp_url(headers: dict) -> str:
    """This server's MCP address as clients use it: S4HC_PUBLIC_URL, else the Cloud Foundry app's one route,
    else the request's host."""
    explicit = os.getenv("S4HC_PUBLIC_URL", "").strip().rstrip("/")
    if explicit:
        return explicit if explicit.endswith("/mcp") else explicit + "/mcp"
    try:
        uris = json.loads(os.getenv("VCAP_APPLICATION") or "{}").get("application_uris") or []
    except (ValueError, AttributeError):
        uris = []
    if len(uris) == 1:  # never guess between several routes
        return f"https://{uris[0]}/mcp"
    host = (headers.get("x-forwarded-host") or headers.get("host") or "localhost").split(",")[0].strip()
    local = host.split(":")[0] in ("localhost", "127.0.0.1", "[::1]")
    proto = (headers.get("x-forwarded-proto") or ("http" if local else "https")).split(",")[0].strip()
    return f"{proto}://{host}/mcp"


def configured_mcp_url() -> str:
    """This server's MCP address from its configuration only (S4HC_PUBLIC_URL, else the Cloud Foundry app's one
    route), never from a request header; "" when neither settles it. For addresses an authorization server sends
    people back to (person_signin.py)."""
    url = public_mcp_url({"host": "\0"})
    return "" if "\0" in url else url


def _base(mcp_url: str) -> str:
    return mcp_url[: -len("/mcp")] if mcp_url.endswith("/mcp") else mcp_url


def metadata(mcp_url: str, own: dict) -> dict:
    """RFC 9728 Protected Resource Metadata as Claude needs it: ``resource`` is exactly the MCP address,
    the authorization server is the connector's XSUAA instance (Claude reads its own metadata)."""
    return {
        "resource": mcp_url,
        "authorization_servers": [own["issuer"]],
        "scopes_supported": scopes(own),
        "bearer_methods_supported": ["header"],
        "resource_name": "SAP S/4HANA Cloud",
    }


def challenge(mcp_url: str, own: dict, error: str | None = None) -> str:
    value = (f'Bearer resource_metadata="{_base(mcp_url)}/.well-known/oauth-protected-resource/mcp", '
             f'scope="{" ".join(scopes(own))}"')
    return value + (f', error="{error}"' if error else "")


class ConnectorAuthMiddleware:
    """Outermost HTTP middleware on the connector (before anything rewrites Host): serves the sign-in
    metadata, and lets into /mcp only a request with a valid connector sign-in."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            response = await self._answer(scope, receive)
            if response is not None:
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)

    @staticmethod
    async def _answer(scope, receive=None):
        from starlette.concurrency import run_in_threadpool
        from starlette.responses import JSONResponse

        own = signin()
        path = scope.get("path", "")
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        if path.startswith("/.well-known/oauth-protected-resource"):
            return JSONResponse(metadata(public_mcp_url(headers), own), headers={"Cache-Control": "no-store"})
        if path.startswith("/signin/"):  # a person signing in to a client's S/4HANA, in their browser
            from . import person_signin
            return await person_signin.answer(scope, receive)
        if path.rstrip("/") != "/mcp" or scope.get("method") == "OPTIONS":
            return None
        token = bearer(headers)
        if token and await run_in_threadpool(verified_person, token):
            return None
        url = public_mcp_url(headers)
        if token and await run_in_threadpool(verified_person, token, False):
            return JSONResponse(
                {"error": "insufficient_scope",
                 "error_description": "You are signed in, but you don't have the SAP S/4HANA Cloud connector's "
                                      "role yet: ask its admins for the role collection S4 MCP Claude."},
                status_code=403, headers={"WWW-Authenticate": challenge(url, own, "insufficient_scope")})
        if not token:
            log.info("Connector request without a sign-in (%s)", headers.get("user-agent", "")[:40])
        return JSONResponse(
            {"error": "invalid_token", "error_description": "Sign in to the SAP S/4HANA Cloud connector."},
            status_code=401, headers={"WWW-Authenticate": challenge(url, own, "invalid_token" if token else None)})

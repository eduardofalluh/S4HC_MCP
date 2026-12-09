"""Several clients' S/4HANA Cloud systems behind one connection, picked per call with ``tenant``.

The Claude connector is signed in to once, but a person works on several clients: each
conversation / project names the one it means (``tenant="lutron"``). Each client's
system is configured on the server only, from environment variables, never in code:

    S4HC_TENANT_<NAME>_BASE_URL       its API host, https://<tenant>-api.s4hana.cloud.sap
    S4HC_TENANT_<NAME>_USER           the communication user of its arrangement(s)
    S4HC_TENANT_<NAME>_PASSWORD       that user's password
    S4HC_TENANT_<NAME>_ALLOWED_USERS  emails and / or @domains who may use it
    S4HC_TENANT_<NAME>_ACCESS_FILE    a file of its own in the access site (access_files.py); without it,
                                      S4HC_ACCESS_FILE, one file for every client with a Client column
    optional: _LEDGER, _LANGUAGE, _CONTROLLING_AREA (defaults for its calls), and
              _ALLOWED_COMPANY_CODES / _ALLOWED_COST_CENTERS (the data scope, as S4HC_ALLOWED_*)
    S4HC_TENANT_<NAME>_SIGNIN_CLIENT_ID  each person signs in to its S/4HANA with their own SAP account
                                      (person_signin.py): its OAuth 2.0 public client. Optional with it:
                                      _SIGNIN_SCOPES (default: the journal entry item, G/L account and G/L
                                      line item services' <SERVICE>_0001), _SIGNIN_AUTHORIZE_URL and
                                      _SIGNIN_TOKEN_URL (default: from its API host). USER / PASSWORD still
                                      read the services a person's sign-in can't reach.

A private cloud (RISE) or on-premise client is reached through a BTP destination instead, usually OnPremise
through the client's Cloud Connector, and then has no BASE_URL / USER / PASSWORD here (the destination holds
the host and any credential):

    S4HC_TENANT_<NAME>_DESTINATION       one SAP user for everyone on its list (BasicAuthentication,
                                      OAuth2ClientCredentials, ...)
    S4HC_TENANT_<NAME>_USER_DESTINATION  each person as themselves: a destination that propagates the person's
                                      connector sign-in (PrincipalPropagation for OnPremise,
                                      OAuth2SAMLBearerAssertion / OAuth2UserTokenExchange / OAuth2JWTBearer).
                                      Never falls back to a shared SAP user.
    Set exactly one of BASE_URL, DESTINATION or USER_DESTINATION.
    S4HC_TENANT_<NAME>_ABAP_WRITES=true  the ABAP tools may change objects on this client (a DEV system only;
                                      also needs S4HC_ABAP_WRITES=true on the server, see tools/abap_write.py)
    S4HC_TENANT_<NAME>_ABAP_SHARED_READS=true  the ABAP read tools may use this client's DESTINATION (one shared
                                      SAP user, as CodeGenie's SAP_BACKEND). Reads only: changes still need
                                      USER_DESTINATION. SAP then sees the shared user; the audit line names the person.
    S4HC_TENANT_<NAME>_ABAP_DATA_PREVIEW=true  the ABAP data tools (SQL and table preview, tools/abap_data.py) may
                                      read this client's business data, as the person (SAP's table authorizations).
    S4HC_TENANT_<NAME>_PERSONAL_LOGIN=true  with DESTINATION: every call runs as each person's own SAP user, which
                                      they type once on a one-time page (personal_login.py); the destination is
                                      only the route (host, Cloud Connector, sap-client), its own user is never sent.

<NAME> is the client's short name, as in CALM_MCP (S4HC_TENANT_BAUER_AFS_* is "bauer_afs").
A field is never filled from another client or from the server's own S4HC_* settings.

Who may open which client:
* on the Claude connector (connector.py): only a person whose sign-in this server verified,
  and who is on that client's list or in the access file; a client with neither serves nobody.
  With no tenant named, the one client a person may use is used; with several, a read answers
  "choose_tenant" so the user is asked, never guessed for.
* on a local (stdio) MCP: the user's own machine and configuration, so every client; with no
  tenant named, the server's own S4HC_BASE_URL as before.
* on any other HTTP deployment (GenAI Studio): ``tenant`` is refused; nothing changes.
"""

from __future__ import annotations

import contextvars
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import Field

from . import access_files, config, connector
from .errors import S4HCError

log = logging.getLogger("s4hc-mcp.tenants")

# A client is named by any of the variables that say where its SAP is. USER_DESTINATION is tried before
# DESTINATION, so S4HC_TENANT_ACME_USER_DESTINATION is client "acme", not a client "acme_user".
_WHERE = ("USER_DESTINATION", "DESTINATION", "BASE_URL")
_DEST_NAME = re.compile(r"^[A-Za-z0-9_-]{1,200}$")


def _client_of(var: str) -> str | None:
    """The <NAME> part of a S4HC_TENANT_<NAME>_BASE_URL / _DESTINATION / _USER_DESTINATION variable."""
    if not var.startswith("S4HC_TENANT_"):
        return None
    rest = var[len("S4HC_TENANT_"):]
    for suffix in _WHERE:
        if rest.endswith("_" + suffix):
            name = rest[:-len(suffix) - 1]
            return name if re.fullmatch(r"[A-Z0-9_]+", name or "") else None
    return None

TENANT_HELP = (
    "Which client's SAP S/4HANA Cloud to read when this connection serves several, e.g. \"lutron\": take it "
    "from the project's or conversation's instructions and pass the same one on every call. If the answer is "
    "\"choose_tenant\", ask the user which of its \"Tenants\" to use; never pick one yourself. Leave it empty "
    "on a connection for one system.")
TenantArg = Annotated[str | None, Field(description=TENANT_HELP)]

# The client chosen for the tool call being run, and the verified person running it (set per call by the
# audit middleware in governance.py, read by dependencies.resolve_connection and the data scope).
CURRENT: contextvars.ContextVar[Tenant | None] = contextvars.ContextVar("s4hc_tenant", default=None)
PERSON: contextvars.ContextVar[str] = contextvars.ContextVar("s4hc_person", default="")
# That person's verified connector token, for a destination that propagates it (USER_DESTINATION). Never logged.
PERSON_TOKEN: contextvars.ContextVar[str] = contextvars.ContextVar("s4hc_person_token", default="")


@dataclass(frozen=True)
class Tenant:
    name: str
    base_url: str
    user: str
    password: str = field(repr=False)
    allowed: tuple[str, ...] = ()
    access_file: str = ""
    ledger: str = ""
    language: str = ""
    controlling_area: str = ""
    company_codes: str = ""  # raw allowlists, parsed by governance like S4HC_ALLOWED_*
    cost_centers: str = ""
    missing: tuple[str, ...] = ()  # what an admin still has to set, by variable name
    own_access_file: bool = False  # access_file is S4HC_TENANT_<NAME>_ACCESS_FILE, not the shared one
    signin_client_id: str = ""  # each person signs in to its S/4HANA (person_signin.py)
    signin_scopes: tuple[str, ...] = ()
    signin_authorize_url: str = ""
    signin_token_url: str = ""
    person_services: frozenset[str] = frozenset()  # services read with the person's sign-in, by name
    destination: str = ""  # a BTP destination with one SAP user for everyone (private cloud / on-premise)
    user_destination: str = ""  # a BTP destination that propagates each person's sign-in
    abap_writes: bool = False  # the ABAP tools may change objects here (a DEV system)
    abap_shared_reads: bool = False  # the ABAP read tools may use the shared DESTINATION user
    abap_data_preview: bool = False  # SQL and table preview of business data (tools/abap_data.py)
    personal_login: bool = False  # each person's own SAP user and password over the DESTINATION's route

    @property
    def signin(self) -> bool:
        return bool(self.signin_client_id)

    @property
    def per_person(self) -> bool:
        """SAP sees each person, not one shared user (for the services the person's identity reaches)."""
        return self.signin or bool(self.user_destination) or self.personal_login


class TenantChoiceNeeded(S4HCError):
    """The caller may use several clients and named none: ask the user, never guess."""

    def __init__(self, choices: list[str]) -> None:
        self.answer = {
            "status": "choose_tenant",
            "message": ("This connection serves several clients' SAP S/4HANA Cloud and no tenant was given. Ask "
                        "the user which one to use, then call again with tenant=<name> and keep it for the rest "
                        "of the conversation. Never pick one yourself."),
            "Tenants": choices,
        }
        super().__init__(f"{self.answer['message']} Choices: {', '.join(choices)}.", "CHOOSE_TENANT")


# The services a person's sign-in reaches by default: those of an arrangement whose scenario allows OAuth 2.0
# (SAP_COM_0241). Cost and profit center masters and plan data are in SAP_COM_0087, Basic / certificate only.
DEFAULT_SIGNIN_SERVICES = (config.JOURNAL_ITEM_SERVICE, config.GLACCOUNT_SERVICE, config.GLLINEITEM_SERVICE)
_SCOPE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")


def service_name(path: str) -> str:
    """API_JOURNALENTRYITEMBASIC_SRV for /sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV."""
    return path.rstrip("/").rsplit("/", 1)[-1].upper()


def _https(url: str) -> bool:
    parts = urlsplit(url or "")
    return parts.scheme == "https" and bool(parts.hostname) and not (parts.username or parts.password) \
        and not parts.query and not parts.fragment


def _signin_fields(prefix: str, base: str, get) -> tuple[dict, list[str]]:
    client_id = get("SIGNIN_CLIENT_ID")
    if not client_id:
        return {}, []
    missing = []
    scopes = tuple(s for s in re.split(r"[\s,;]+", get("SIGNIN_SCOPES")) if s) \
        or tuple(f"{service_name(p)}_0001" for p in DEFAULT_SIGNIN_SERVICES)
    if not all(_SCOPE.match(s) for s in scopes):
        missing.append(f"{prefix}SIGNIN_SCOPES (scope names such as API_JOURNALENTRYITEMBASIC_SRV_0001)")
    authorize = get("SIGNIN_AUTHORIZE_URL") or (
        f"{base.replace('-api.', '.', 1)}/sap/bc/sec/oauth2/authorize" if base else "")
    token = get("SIGNIN_TOKEN_URL") or (f"{base}/sap/public/bc/sec/oauth2/token" if base else "")
    for var, url in (("SIGNIN_AUTHORIZE_URL", authorize), ("SIGNIN_TOKEN_URL", token)):
        if base and not _https(url):
            missing.append(f"{prefix}{var} (an https address without a query)")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", client_id):
        missing.append(f"{prefix}SIGNIN_CLIENT_ID (the OAuth client's name, e.g. its inbound user)")
    return {"signin_client_id": client_id, "signin_scopes": scopes, "signin_authorize_url": authorize.rstrip("/"),
            "signin_token_url": token.rstrip("/"),
            "person_services": frozenset(re.sub(r"_\d{4}$", "", s).upper() for s in scopes)}, missing


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(name or "").strip().lower()).strip("_")


def _split(value: str) -> tuple[str, ...]:
    return tuple(a.lower() for a in re.split(r"[\s,;]+", value or "") if a)


def configured() -> dict[str, Tenant]:
    """Every client set on the server, by name."""
    out: dict[str, Tenant] = {}
    names = sorted({n for var, value in os.environ.items() if value.strip() and (n := _client_of(var))})
    for raw_name in names:
        prefix = f"S4HC_TENANT_{raw_name}_"

        def get(key: str, prefix: str = prefix) -> str:
            return os.getenv(prefix + key, "").strip()

        name = norm(raw_name)
        if not name:
            continue
        missing = []
        if name != raw_name.lower():  # S4HC_TENANT_BAUER__AFS_*: callers say "bauer_afs" and never reach it
            missing.append(f"{prefix}* (rename to S4HC_TENANT_{name.upper()}_*: single underscores only)")
        raw_url, dest, user_dest = get("BASE_URL"), get("DESTINATION"), get("USER_DESTINATION")
        if sum(map(bool, (raw_url, dest, user_dest))) > 1:
            missing.append(f"{prefix}BASE_URL / DESTINATION / USER_DESTINATION (set exactly one of them)")
        for var, value in (("DESTINATION", dest), ("USER_DESTINATION", user_dest)):
            if value and not _DEST_NAME.match(value):
                missing.append(f"{prefix}{var} (a BTP destination's name: letters, digits, _ and - only)")
        personal = get("PERSONAL_LOGIN").lower() == "true"
        if personal and not dest:
            missing.append(f"{prefix}DESTINATION (PERSONAL_LOGIN needs the destination that routes to the system)")
        own_file = access_files.parse_path(get("ACCESS_FILE"))
        signin: dict = {}
        base = ""
        if dest or user_dest:
            # The destination holds the host and any credential: a password here would never be used.
            missing += [f"{prefix}{k} (remove it: the BTP destination holds the credential)"
                        for k in ("USER", "PASSWORD", "SIGNIN_CLIENT_ID") if os.getenv(prefix + k, "").strip()]
            user = ""
        else:
            try:
                base = config.get_base_url(raw_url)
            except S4HCError:
                missing.append(f"{prefix}BASE_URL (a plain https://<tenant>-api.s4hana.cloud.sap address)")
            user = get("USER")
            missing += [prefix + k for k in ("USER", "PASSWORD") if not os.getenv(prefix + k, "").strip()]
            signin, signin_missing = _signin_fields(prefix, base, get)
            missing += signin_missing
        # Read straight from the environment: a secret scanner reads `password=<name>` as a literal password.
        out[name] = Tenant(
            name=name, base_url=base, user=user,
            password="" if (dest or user_dest) else os.getenv(prefix + "PASSWORD", ""),
            allowed=_split(get("ALLOWED_USERS")),
            access_file=own_file or access_files.parse_path(os.getenv("S4HC_ACCESS_FILE", "")),
            own_access_file=bool(own_file),
            ledger=get("LEDGER"), language=get("LANGUAGE"), controlling_area=get("CONTROLLING_AREA"),
            company_codes=get("ALLOWED_COMPANY_CODES"), cost_centers=get("ALLOWED_COST_CENTERS"),
            missing=tuple(missing), destination=dest, user_destination=user_dest,
            abap_writes=get("ABAP_WRITES").lower() == "true",
            abap_shared_reads=get("ABAP_SHARED_READS").lower() == "true", personal_login=personal,
            abap_data_preview=get("ABAP_DATA_PREVIEW").lower() == "true", **signin)
    return out


def find(name: str, choices) -> Tenant | None:
    want = norm(name)
    return next((t for t in choices if t.name == want), None)


def allows(tenant: Tenant, email: str) -> bool:
    """Whether the verified person may use the client: on its list, or in the access file on its row."""
    return bool(email) and (connector.on_list(email, tenant.allowed) or access_files.is_listed(
        email, tenant.access_file, (tenant.name,), own=tenant.own_access_file))


def _request(ctx):
    try:
        return ctx.request_context.request  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001 — no request: a local (stdio) MCP
        return None


def mode(ctx) -> str:
    """"connector" (the Claude connector), "local" (stdio with clients set) or "off". On the connector it is
    always "connector", with or without a request: nothing there opens a client without a verified person."""
    if connector.on():
        return "connector"
    if _request(ctx) is not None:
        return "off"
    return "local" if configured() else "off"


def caller_email(ctx) -> str:
    """The verified person on the connector (their email, lower-case), else ""."""
    request = _request(ctx)
    if request is None or not connector.on():
        return ""
    person = connector.verified_person(connector.bearer(request.headers))
    return connector.person_email(person) if person else ""


def caller_token(ctx) -> str:
    """The connector token of the call's person, once verified (for USER_DESTINATION clients), else ""."""
    request = _request(ctx)
    if request is None or not connector.on():
        return ""
    token = connector.bearer(request.headers)
    return token if token and connector.verified_person(token) else ""


def names_for(ctx) -> list[str]:
    """The clients this caller may pick with ``tenant``."""
    m = mode(ctx)
    if m == "local":
        return sorted(configured())
    if m == "connector":
        email = PERSON.get() or caller_email(ctx)
        return sorted(t.name for t in configured().values() if allows(t, email))
    return []


def current() -> Tenant | None:
    return CURRENT.get()


def access_problem() -> str:
    """Why an access file of the clients couldn't be read just now ("" when none failed)."""
    files = [t.access_file for t in configured().values() if t.access_file]
    if files and not access_files.ready():
        return "the server has no Microsoft Graph app or access site set: S4HC_GRAPH_*, S4HC_ACCESS_SITE"
    return next(iter(sorted({access_files.problem(f) for f in files} - {""})), "")


def _ready(t: Tenant) -> Tenant:
    if t.missing:
        raise S4HCError(f'The SAP S/4HANA Cloud of "{t.name}" is not fully set up on the server: '
                        f'{", ".join(t.missing)} not set. Tell the connector\'s admins.', "NOT_CONFIGURED")
    return t


def _not_allowed(t: Tenant) -> S4HCError:
    if t.access_file and not access_files.ready():
        return S4HCError(f'The SAP S/4HANA Cloud of "{t.name}" lets in the people in the S4 access file, but the '
                         "server can't read that file yet: ask the connector's admins to set up its Microsoft Graph "
                         "app and access site (S4HC_GRAPH_*, S4HC_ACCESS_SITE).", "TENANT_NOT_ALLOWED")
    if t.access_file and (reason := access_files.problem(t.access_file)):
        return S4HCError(f'The S4 access file couldn\'t be read just now ({reason}). Try again in a minute; if it '
                         "keeps happening, tell the connector's admins.", "TENANT_NOT_ALLOWED")
    where = "the S4 access file (its project's PM can add you; access follows within 5 minutes)" \
        if t.access_file else "its list"
    return S4HCError(f'You may not use the SAP S/4HANA Cloud of "{t.name}": you are not in {where}. Or ask the '
                     f"connector's admins (S4HC_TENANT_{t.name.upper()}_ALLOWED_USERS).", "TENANT_NOT_ALLOWED")


def select(ctx, name: str | None, ask: bool = True) -> Tenant | None:
    """The client this call is for, or None (the connection's one system, as before). Raises when the
    caller may not have it, names one that doesn't exist, or (``ask``) must choose between several."""
    name = str(name or "").strip()
    m = mode(ctx)
    if m == "off":
        if name:
            raise S4HCError(f'This connection serves one SAP S/4HANA Cloud and can\'t open "{name}": leave '
                            "tenant empty.", "NOT_CONFIGURED")
        return None
    everyone = configured()
    if m == "local":
        if not name:
            return None
        t = find(name, everyone.values())
        if t is None:
            raise S4HCError(f'No client called "{name}". Clients: {", ".join(sorted(everyone)) or "none"}.',
                            "UNKNOWN_TENANT")
        return _ready(t)
    email = PERSON.get() or caller_email(ctx)
    if not email:
        raise S4HCError("Sign in to the SAP S/4HANA Cloud connector first.", "UNAUTHORIZED_SCOPE")
    mine = [t for t in everyone.values() if allows(t, email)]
    if not name:
        if len(mine) == 1:
            # An access file that couldn't be read may hide another client of theirs: then don't open the one
            # that's left without being told, the call may have meant the other.
            unread = sorted({access_files.problem(t.access_file, transient_only=True) for t in everyone.values()
                             if t.name != mine[0].name and t.access_file} - {""})
            if unread:
                raise S4HCError(f"The S4 access file couldn't be read just now ({unread[0]}), so it isn't certain "
                                "which clients you may use: call again with tenant=<the client>, or try again in a "
                                "minute.", "CHOOSE_TENANT")
            return _ready(mine[0])
        if mine and ask:
            raise TenantChoiceNeeded(sorted(t.name for t in mine))
        if not ask:  # the health check lists what the caller may pick instead
            return None
        problems = {access_files.problem(t.access_file) for t in everyone.values() if t.access_file} - {""}
        if problems:
            raise S4HCError(f"The S4 access file couldn't be read just now ({sorted(problems)[0]}). Try again in "
                            "a minute; if it keeps happening, tell the connector's admins.", "NO_TENANT")
        raise S4HCError("You have no client's SAP S/4HANA Cloud on this connector yet: ask your project's PM to "
                        "add you to the S4 access file, or the connector's admins.", "NO_TENANT")
    t = find(name, mine)
    if t is None:
        exists = find(name, everyone.values())
        if exists is not None:
            raise _not_allowed(exists)
        raise S4HCError(f'No client called "{name}" on this connector. Yours: '
                        f'{", ".join(sorted(x.name for x in mine)) or "none"}.', "UNKNOWN_TENANT")
    return _ready(t)

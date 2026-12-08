"""Test kit for the Claude connector: a generated signing key, sign-in tokens, a fake BTP binding and
Excel workbooks. Made-up hosts (example.com) and people; nothing here reaches a real service."""

from __future__ import annotations

import io
import json
import time
import zipfile

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

XSUAA_URL = "https://s4-test.authentication.example.com"
XSAPPNAME = "s4-mcp-claude!t1"
CLIENT_ID = "sb-s4-mcp-claude!t1"
SCOPE = f"{XSAPPNAME}.Claude"
INSTANCE = "s4-mcp-claude-auth"
ROUTE = "syntax-s4-mcp.cfapps.example.com"
ACCESS_SITE = "https://contoso.sharepoint.com/sites/S4Access"

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwks(key=KEY, kid: str = "key-1") -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    return {"keys": [{**jwk, "kid": kid, "alg": "RS256", "use": "sig"}]}


def vcap_services(name: str = INSTANCE, url: str = XSUAA_URL, xsappname: str = XSAPPNAME,
                  clientid: str = CLIENT_ID, label: str = "xsuaa", copies: int = 1,
                  clientsecret: str | None = None) -> str:
    credentials = {"url": url, "xsappname": xsappname, "clientid": clientid}
    if clientsecret:
        credentials["clientsecret"] = clientsecret
    one = {"name": name, "label": label, "plan": "application", "credentials": credentials}
    return json.dumps({label: [one] * copies})


def token(email: str = "pat@example.com", *, scope=(SCOPE, "openid"), key=KEY, kid: str = "key-1",
          origin: str = "syntax-idp", iss: str = f"{XSUAA_URL}/oauth/token", aud=(XSAPPNAME, CLIENT_ID),
          cid: str = CLIENT_ID, grant_type: str = "authorization_code", exp_in: int = 600, **extra) -> str:
    now = int(time.time())
    claims = {"iss": iss, "aud": list(aud), "cid": cid, "exp": now + exp_in, "iat": now,
              "grant_type": grant_type, "user_name": email, "email": email, "origin": origin,
              "scope": list(scope), **extra}
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm="RS256",
                      headers={"kid": kid})


def connector_env(monkeypatch, **extra) -> None:
    """The connector's settings, as on BTP."""
    monkeypatch.setenv("S4HC_SIGNIN_INSTANCE", INSTANCE)
    monkeypatch.setenv("VCAP_SERVICES", vcap_services())
    monkeypatch.setenv("VCAP_APPLICATION", json.dumps({"application_uris": [ROUTE]}))
    for k, v in extra.items():
        monkeypatch.setenv(k, v)


def tenant_env(monkeypatch, name: str, user: str, password: str, allowed: str = "", **extra) -> None:
    """A client's settings, S4HC_TENANT_<NAME>_*, with a made-up SAP API host."""
    prefix = f"S4HC_TENANT_{name.upper()}_"
    monkeypatch.setenv(prefix + "BASE_URL", f"https://{name.replace('_', '')}-api.s4hana.cloud.sap")
    monkeypatch.setenv(prefix + "USER", user)
    monkeypatch.setenv(prefix + "PASSWORD", password)
    if allowed:
        monkeypatch.setenv(prefix + "ALLOWED_USERS", allowed)
    for k, v in extra.items():
        monkeypatch.setenv(prefix + k, v)


class Request:
    def __init__(self, headers: dict | None = None) -> None:
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}


class Ctx:
    """A tool call's context over HTTP (request None: a local MCP)."""

    def __init__(self, headers: dict | None = None, http: bool = True) -> None:
        self.request_context = type("RC", (), {"request": Request(headers) if http else None})()


def signed_in(email: str = "pat@example.com", headers: dict | None = None, **kw) -> Ctx:
    return Ctx({"Authorization": f"Bearer {token(email, **kw)}", **(headers or {})})


# --- an .xlsx workbook, with the parts the reader needs, as Excel writes them ---

def _cell(ref: str, value) -> str:
    if isinstance(value, (int, float)):
        return f'<c r="{ref}"><v>{value}</v></c>'
    text = str(value).replace("&", "&amp;").replace("<", "&lt;")
    return f'<c r="{ref}" t="inlineStr"><is><t>{text}</t></is></c>'


def workbook(rows: list[list], title_rows: int = 0) -> bytes:
    """A workbook whose first sheet holds ``rows`` (the first one the headings), below ``title_rows``."""
    body = []
    for r, row in enumerate([["S4 access"]] * title_rows + rows, start=1):
        cells = "".join(_cell(f"{chr(65 + c)}{r}", v) for c, v in enumerate(row) if v != "")
        body.append(f'<row r="{r}">{cells}</row>')
    m = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    pkg = "http://schemas.openxmlformats.org/package/2006/relationships"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("xl/workbook.xml", f'<workbook xmlns="{m}" xmlns:r="{r_ns}"><sheets>'
                                      f'<sheet name="Access" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{pkg}"><Relationship Id="rId1" '
                                                 f'Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{m}"><sheetData>{"".join(body)}'
                                               f'</sheetData></worksheet>')
    return out.getvalue()


ACCESS_ROWS = [  # who may open which client by the file; kim's row has expired
    ["Client", "Email", "Name", "Added by", "Added on", "Until"],
    ["nhl", "pat@example.com", "Pat", "pm@example.com", "2026-11-01", ""],
    ["NHL", "sam@example.org", "Sam", "pm@example.com", "2026-11-01", "2099-12-31"],
    ["Bauer AFS", "sam@example.org", "Sam", "pm@example.com", "2026-11-01", ""],
    ["nhl", "kim@example.net", "Kim", "pm@example.com", "2026-01-01", "2026-01-31"],
]

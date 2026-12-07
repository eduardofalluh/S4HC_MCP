"""Microsoft Graph, with the server's own app registration (client credentials), for access_files.py.

    S4HC_GRAPH_TENANT_ID   S4HC_GRAPH_CLIENT_ID   S4HC_GRAPH_CLIENT_SECRET

The same app as CALM_MCP's (CALM_GRAPH_*): application permission Sites.Selected, granted
read on the one access site only. Its secret comes from the environment, never from code.
"""

from __future__ import annotations

import os
import re
import time
from urllib.parse import quote

import requests

GRAPH = "https://graph.microsoft.com/v1.0"
EMAIL = re.compile(r"^[^@\s'\"/\\?#%&]+@[^@\s'\"/\\?#%&]+\.[^@\s'\"/\\?#%&]+$")
TIMEOUT = 15
_token: tuple[float, str] | None = None


def ready() -> bool:
    """Whether the server has a Graph app to read access files with."""
    return all(os.getenv(k, "").strip() for k in
               ("S4HC_GRAPH_TENANT_ID", "S4HC_GRAPH_CLIENT_ID", "S4HC_GRAPH_CLIENT_SECRET"))


def _graph_token() -> str:
    global _token
    if _token and _token[0] > time.monotonic():
        return _token[1]
    tenant = quote(os.getenv("S4HC_GRAPH_TENANT_ID", "").strip(), safe="")
    resp = requests.post(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", timeout=TIMEOUT, data={
        "grant_type": "client_credentials", "scope": "https://graph.microsoft.com/.default",
        "client_id": os.getenv("S4HC_GRAPH_CLIENT_ID", "").strip(),
        "client_secret": os.getenv("S4HC_GRAPH_CLIENT_SECRET", "").strip()})
    resp.raise_for_status()
    body = resp.json()
    _token = (time.monotonic() + max(int(body.get("expires_in", 3600)) - 120, 60), body["access_token"])
    return _token[1]


def get(path: str, **kwargs) -> requests.Response:
    """GET on Graph (read only), with the app's token."""
    return requests.get(GRAPH + path, timeout=TIMEOUT, allow_redirects=False, **kwargs,
                        headers={"Authorization": f"Bearer {_graph_token()}", "Accept": "application/json"})


def reset() -> None:
    global _token
    _token = None

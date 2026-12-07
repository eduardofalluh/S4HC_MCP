"""Who may use a client's S/4HANA through the connector, from an Excel file in SharePoint.

One workbook for every client, ``S4HC_ACCESS_FILE`` (e.g. ``S4 Access.xlsx``), in the
document library of one locked SharePoint site, ``S4HC_ACCESS_SITE`` (its address, e.g.
https://contoso.sharepoint.com/sites/SAPCloudALMAccess, the same site as CALM_MCP's):

    Client | Email | Name | Added by | Added on | Until

A row counts only for the client it names: its tenant name on the server (``lutron``, or
"Bauer AFS" for ``bauer_afs``). A client can have a file of its own instead,
``S4HC_TENANT_<NAME>_ACCESS_FILE``, whose rows all count for it (no Client column needed).

Only Client, Email and Until are read: Until left empty means no end date, a past date
means no access. The server reads the file with its Microsoft Graph app (graph.py,
Sites.Selected with read on that one site). A list is kept 5 minutes, so a change
applies within 5 minutes. A file that can't be read lets nobody in by file and is asked
for again after a minute; why is logged, never anyone's data.

Ported from CALM_MCP (src/calm/access_files.py).
"""

from __future__ import annotations

import io
import logging
import os
import posixpath
import re
import threading
import time
import zipfile
from datetime import date, datetime, timedelta, timezone
from typing import Literal
from urllib.parse import quote, unquote, urlparse
from xml.etree import ElementTree

import requests

from . import graph

log = logging.getLogger("s4hc-mcp.access-file")

TTL = 300.0
RETRY_AFTER = 60.0  # a file that couldn't be read is asked for again after this
MAX_BYTES = 5_000_000  # the workbook, and each part of it once unzipped
HEADER_ROWS = 20  # the Email header is looked for in a sheet's first rows
_SEGMENT = re.compile(r'^[^\\/:*?"<>|#%\x00-\x1f]+$')
_HOST = re.compile(r"^[a-z0-9.-]+$")
_REF = re.compile(r"^([A-Z]+)\d+$")
_M = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_PKG = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_EMAIL_HEADERS = {"email", "e-mail", "email address", "e-mail address"}
_UNTIL_HEADERS = {"until", "access until", "valid until"}
_CLIENT_HEADERS = {"client", "tenant"}
_NOT_NAME = re.compile(r"[^a-z0-9]+")

_lists: dict[tuple[str, str], tuple[float, dict[str, frozenset[str]]]] = {}
_problems: dict[tuple[str, str], tuple[float, str, bool]] = {}  # until, why, whether it may pass by itself
_site_ids: dict[str, str] = {}
_loading: dict[tuple[str, str], threading.Lock] = {}  # one read of a file at a time (callers run in threads)
_loading_guard = threading.Lock()
WAIT_FOR_LOAD = 3 * graph.TIMEOUT + 5  # a caller waiting for another's read gives up after this


class AccessFileError(Exception):
    """Why an access file can't be used. Never names anyone in it."""

    def __init__(self, message: str, retry_after: float = 0.0, transient: bool = False) -> None:
        super().__init__(message)
        self.retry_after = retry_after  # what Microsoft asked for (429 / 503 Retry-After), in seconds
        self.transient = transient  # an outage that may pass by itself, not a file or permission to fix


def parse_path(value: str) -> str:
    """The file's path in the access site's library (``S4 Access.xlsx``, ``lutron/S4 Access.xlsx``), or ""."""
    value = (value or "").strip().strip("/")
    parts = value.split("/")
    if value.lower().endswith(".xlsx") and len(value) <= 400 and all(
            p.strip() and p not in (".", "..") and _SEGMENT.match(p) for p in parts):
        return value
    if value:
        log.warning("ACCESS_FILE: %r is not the path of an .xlsx file in the access site's library; left out", value)
    return ""


def _site() -> tuple[str, str] | None:
    """(host, "sites/<name>") from S4HC_ACCESS_SITE, or None when it isn't a SharePoint site address."""
    url = urlparse(os.getenv("S4HC_ACCESS_SITE", "").strip())
    parts = [unquote(p) for p in url.path.split("/") if p]
    host = (url.hostname or "").lower()
    if (url.scheme != "https" or not _HOST.match(host) or len(parts) < 2
            or parts[0].lower() not in ("sites", "teams") or not _SEGMENT.match(parts[1])):
        return None
    return host, f"{parts[0].lower()}/{parts[1]}"


def ready() -> bool:
    """Whether the server can read access files: a Graph app and the access site's address."""
    return graph.ready() and _site() is not None


def _retry_after(resp: requests.Response) -> float:
    try:
        return min(max(float(resp.headers.get("Retry-After", "0")), 0.0), 600.0)
    except (TypeError, ValueError, AttributeError):
        return 0.0


def _raise_for(resp: requests.Response, what: str) -> None:
    if resp.status_code in (429, 503):
        raise AccessFileError(f"Microsoft answered HTTP {resp.status_code} for {what} (busy)", _retry_after(resp),
                              transient=True)
    if resp.status_code in (401, 403):
        raise AccessFileError(f"Microsoft refused to read {what} (HTTP {resp.status_code}): the Graph app needs "
                              "Sites.Selected, granted read on the access site")
    if resp.status_code == 404:
        raise AccessFileError(f"{what} was not found")
    if resp.status_code >= 300:
        raise AccessFileError(f"Microsoft answered HTTP {resp.status_code} for {what}",
                              transient=resp.status_code >= 500)


def _site_id() -> str:
    host, path = _site() or ("", "")
    key = f"{host}:/{path}"
    if key not in _site_ids:
        resp = graph.get(f"/sites/{host}:/{quote(path)}", params={"$select": "id"})
        _raise_for(resp, "the access site")
        _site_ids[key] = str(resp.json()["id"])
    return _site_ids[key]


def _load(path: str) -> dict[str, frozenset[str]]:
    site = quote(_site_id(), safe=",")
    resp = graph.get(f"/sites/{site}/drive/root:/{quote(path)}")
    _raise_for(resp, f'the file "{path}"')
    item = resp.json()
    url = str(item.get("@microsoft.graph.downloadUrl") or "")
    if "file" not in item or not url.startswith("https://"):
        raise AccessFileError(f'"{path}" is not a file')
    if int(item.get("size") or 0) > MAX_BYTES:
        raise AccessFileError(f'"{path}" is larger than {MAX_BYTES // 1_000_000} MB')
    # A short-lived pre-authenticated link: no Graph token is sent to it.
    data = requests.get(url, timeout=graph.TIMEOUT, allow_redirects=False)
    _raise_for(data, f'the file "{path}"')
    return read_access(data.content, f'"{path}"')


def client_name(value: str) -> str:
    """A client as tenants are named (tenants.norm): "Bauer AFS" → "bauer_afs"."""
    return _NOT_NAME.sub("_", str(value).strip().lower()).strip("_")


def _in(people: dict[str, frozenset[str]], email: str, names, own: bool) -> bool:
    if "" in people:  # no Client column: everyone in it, but only in a client's own file
        return own and email in people[""]
    return any(email in people.get(client_name(n), ()) for n in names if n)


def is_listed(email: str, path: str, names=(), own: bool = False) -> bool:
    """Whether the verified person is in the access file at ``path``, on a row for the client called one of
    ``names``. A file without a Client column counts only as a client's ``own`` file: the shared one
    (S4HC_ACCESS_FILE) must name the client on every row, or it would open every client. Fails closed."""
    email = (email or "").strip().lower()
    if not path or not graph.EMAIL.match(email):
        return False
    if not ready():
        log.warning("An access file is set but the server can't read access files (S4HC_GRAPH_*, S4HC_ACCESS_SITE): "
                    "nobody gets in by file")
        return False
    key = (os.getenv("S4HC_ACCESS_SITE", "").strip(), path)
    hit = _lists.get(key)
    if hit and hit[0] > time.monotonic():
        return _in(hit[1], email, names, own)
    with _loading_guard:
        lock = _loading.setdefault(key, threading.Lock())
    if not lock.acquire(timeout=WAIT_FOR_LOAD):  # another caller's read is stuck: don't pile up behind it
        return False
    try:
        now = time.monotonic()  # what the read that held the lock left behind
        hit = _lists.get(key)
        if hit and hit[0] > now:
            return _in(hit[1], email, names, own)
        failed = _problems.get(key)
        if failed and failed[0] > now:
            return False
        try:
            people = _load(path)
        except Exception as exc:  # noqa: BLE001 — an outage, a refused permission or a broken file: nobody by file
            known = isinstance(exc, AccessFileError)
            reason = str(exc) if known else type(exc).__name__
            log.warning("Couldn't read the access file %s: %s", path, reason)
            _problems[key] = (time.monotonic() + max(RETRY_AFTER, getattr(exc, "retry_after", 0.0)), reason,
                              exc.transient if known else True)  # a timeout or a dropped connection passes
            return False
        _problems.pop(key, None)
        _lists[key] = (time.monotonic() + TTL, people)
    finally:
        lock.release()
    if "" in people and not own:
        log.warning("Access file %s has no Client column: as the shared file it lets nobody in (a client's own "
                    "file, S4HC_TENANT_<NAME>_ACCESS_FILE, may leave it out)", path)
    return _in(people, email, names, own)


def problem(path: str, transient_only: bool = False) -> str:
    """Why the access file at ``path`` couldn't be read just now ("" when it could, or wasn't tried). With
    ``transient_only``, only an outage that may pass by itself (Microsoft busy or down, a timeout), not a
    missing file or permission, which an admin has to fix."""
    hit = _problems.get((os.getenv("S4HC_ACCESS_SITE", "").strip(), path))
    if not hit or hit[0] <= time.monotonic() or (transient_only and not hit[2]):
        return ""
    return hit[1]


def reset() -> None:
    _lists.clear()
    _problems.clear()
    _site_ids.clear()
    _loading.clear()


def _plain(name: str) -> str:
    """A part name from inside a workbook, safe to put in a log line or a message (anyone who can edit the
    file chooses it): no line breaks or other characters that could forge a log line."""
    return re.sub(r"[^A-Za-z0-9._/-]", "?", str(name))[:80]


# --- reading the workbook (an .xlsx is a zip of XML parts) ---

def read_access(data: bytes, label: str = "the file", today: date | None = None) -> dict[str, frozenset[str]]:
    """The emails in the first sheet with an Email column, by client (``""`` when it has no Client column),
    leaving out rows whose Until has passed."""
    today = today or datetime.now(timezone.utc).date()
    if len(data) > MAX_BYTES:
        raise AccessFileError(f"{label} is larger than {MAX_BYTES // 1_000_000} MB")
    try:
        book = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise AccessFileError(f"{label} is not an .xlsx workbook") from None
    with book:
        workbook = _xml(book, "xl/workbook.xml")
        props = workbook.find(f"{_M}workbookPr")
        date1904 = props is not None and props.get("date1904", "").lower() in ("1", "true")
        targets = {r.get("Id"): r.get("Target", "") for r in
                   _xml(book, "xl/_rels/workbook.xml.rels").iter(f"{_PKG}Relationship")}
        shared = ([_text(si) for si in _xml(book, "xl/sharedStrings.xml").iter(f"{_M}si")]
                  if "xl/sharedStrings.xml" in book.namelist() else [])
        for sheet in workbook.iter(f"{_M}sheet"):
            target = targets.get(sheet.get(f"{_R}id"), "")
            name = target.lstrip("/") if target.startswith("/") else posixpath.normpath("xl/" + target)
            found = _people(_rows(_xml(book, name), shared), date1904, today, label)
            if found is not None:
                return found
    raise AccessFileError(f'{label} has no "Email" column')


def _xml(book: zipfile.ZipFile, name: str) -> ElementTree.Element:
    try:
        with book.open(name) as part:
            raw = part.read(MAX_BYTES + 1)
    except KeyError:
        raise AccessFileError(f"the workbook has no {_plain(name)}") from None
    if len(raw) > MAX_BYTES or b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise AccessFileError("the workbook has a part that is too large or isn't plain XML")
    try:
        return ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        raise AccessFileError(f"the workbook's {_plain(name)} isn't readable XML") from None


def _text(node: ElementTree.Element | None) -> str:
    """A string item's text, without its phonetic guide."""
    if node is None:
        return ""
    parts = [node.find(f"{_M}t")] + [r.find(f"{_M}t") for r in node.findall(f"{_M}r")]
    return "".join(t.text or "" for t in parts if t is not None)


def _rows(sheet: ElementTree.Element, shared: list[str]) -> list[tuple[int, dict[int, str]]]:
    rows, next_row = [], 1
    for row in sheet.iter(f"{_M}row"):
        number = int(row.get("r") or next_row)
        next_row, cells, next_col = number + 1, {}, 0
        for cell in row.findall(f"{_M}c"):
            ref = _REF.match(cell.get("r") or "")
            col = _column(ref.group(1)) if ref else next_col
            next_col = col + 1
            kind, value = cell.get("t"), cell.find(f"{_M}v")
            text = (value.text or "") if value is not None else ""
            if kind == "inlineStr":
                text = _text(cell.find(f"{_M}is"))
            elif kind == "s":
                text = shared[int(text)] if text.isdigit() and int(text) < len(shared) else ""
            cells[col] = text
        rows.append((number, cells))
    return rows


def _column(letters: str) -> int:
    index = 0
    for ch in letters:
        index = index * 26 + ord(ch) - 64
    return index - 1


def _heading(value: str) -> str:
    return " ".join(str(value).split()).lower().rstrip(":")


def _people(rows, date1904: bool, today: date, label: str) -> dict[str, frozenset[str]] | None:
    """The people in a sheet, or None when it has no Email header in its first rows."""
    start = next((i for i, (_, cells) in enumerate(rows[:HEADER_ROWS])
                  if any(_heading(v) in _EMAIL_HEADERS for v in cells.values())), None)
    if start is None:
        return None
    headings = {col: _heading(v) for col, v in rows[start][1].items()}
    email_col = next(col for col, h in headings.items() if h in _EMAIL_HEADERS)
    until_col = next((col for col, h in headings.items() if h in _UNTIL_HEADERS), None)
    client_col = next((col for col, h in headings.items() if h in _CLIENT_HEADERS), None)
    people: dict[str, set[str]] = {"": set()} if client_col is None else {}  # "": the file is for one client
    skipped = []
    for number, cells in rows[start + 1:]:
        email = cells.get(email_col, "").strip().lower().removeprefix("mailto:")
        if not email:
            continue
        client = client_name(cells.get(client_col, "")) if client_col is not None else ""
        if client_col is not None and not client:
            skipped.append(f"row {number}: no Client")
            continue
        if not graph.EMAIL.match(email):
            skipped.append(f"row {number}: not an email address")
            continue
        until = _date(cells.get(until_col, "") if until_col is not None else "", date1904)
        if until is False:
            skipped.append(f"row {number}: Until is not a date")
            continue
        if until is None or until >= today:
            people.setdefault(client, set()).add(email)
    if skipped:
        log.warning("Access file %s: %d row(s) not used (%s)", label, len(skipped), "; ".join(skipped[:10]))
    log.info("Access file %s: %d rows in use, %d client(s)", label, sum(map(len, people.values())), len(people))
    return {client: frozenset(emails) for client, emails in people.items()}


def _date(value: str, date1904: bool) -> date | None | Literal[False]:
    """An Until cell: None when empty, False when it isn't a date. Excel stores dates as day numbers."""
    value = str(value).strip()
    if not value:
        return None
    try:
        serial = float(value)
    except ValueError:
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return False
    if not 0 < serial < 2958466:
        return False
    return (date(1904, 1, 1) if date1904 else date(1899, 12, 30)) + timedelta(days=int(serial))

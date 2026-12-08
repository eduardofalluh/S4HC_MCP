"""The S4 access file (src/s4hc/access_files.py, graph.py): reading the workbook, reading it through
Microsoft Graph, keeping it 5 minutes, and failing closed. A generated workbook and a fake Graph."""

from __future__ import annotations

import io
import logging
import secrets
import zipfile
from datetime import date

import pytest
import requests

import connector_kit as kit
from src.s4hc import access_files, connector, graph, tenants
from src.s4hc.access_files import AccessFileError, read_access
from src.s4hc.errors import S4HCError

TODAY = date(2026, 12, 7)
GRAPH_SECRET = secrets.token_urlsafe(24)


def serial(d: date) -> int:
    return (d - date(1899, 12, 30)).days


# ------------------------------------------------------------ the workbook

def test_reads_rows_by_client_and_leaves_out_expired_ones():
    assert read_access(kit.workbook(kit.ACCESS_ROWS), today=TODAY) == {
        "nhl": frozenset({"pat@example.com", "sam@example.org"}),
        "bauer_afs": frozenset({"sam@example.org"}),
    }


def test_headings_below_a_title():
    assert read_access(kit.workbook(kit.ACCESS_ROWS, title_rows=3), today=TODAY)["nhl"] == \
        {"pat@example.com", "sam@example.org"}


def test_a_file_for_one_client_has_no_client_column():
    rows = [["E-mail address", "Valid until"], ["Pat@Example.com", ""], ["mailto:lee@example.org", ""]]
    assert read_access(kit.workbook(rows), today=TODAY) == {"": frozenset({"pat@example.com", "lee@example.org"})}


def test_excel_day_numbers_in_until():
    rows = [["Client", "Email", "Until"], ["nhl", "pat@example.com", serial(date(2099, 12, 31))],
            ["nhl", "kim@example.net", serial(date(2026, 1, 31))], ["nhl", "lee@example.org", serial(TODAY)]]
    assert read_access(kit.workbook(rows), today=TODAY) == {"nhl": frozenset({"pat@example.com", "lee@example.org"})}


def test_unusable_rows_are_left_out_without_naming_anyone(caplog):
    caplog.set_level(logging.INFO, logger="s4hc-mcp.access-file")
    rows = [["Client", "Email", "Until"], ["nhl", "nobody-at-example", ""], ["", "pat@example.com", ""],
            ["nhl", "lee@example.org", "next spring"], ["nhl", "sam@example.org", ""]]
    assert read_access(kit.workbook(rows), today=TODAY) == {"nhl": frozenset({"sam@example.org"})}
    assert "3 row(s) not used" in caplog.text
    for value in ("nobody-at-example", "pat@example.com", "lee@example.org", "next spring", "sam@example.org"):
        assert value not in caplog.text


def _zip(parts: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, text in parts.items():
            z.writestr(name, text)
    return out.getvalue()


@pytest.mark.parametrize("data, message", [
    (b"Client,Email\nnhl,pat@example.com\n", "not an .xlsx workbook"),
    (kit.workbook([["Client", "Name"], ["nhl", "Pat"]]), 'no "Email" column'),
    (_zip({"xl/workbook.xml": '<!DOCTYPE x [<!ENTITY a "b">]><workbook/>'}), "isn't plain XML"),
    (_zip({"xl/other.xml": "<x/>"}), "has no xl/workbook.xml"),
])
def test_a_broken_file_is_refused(data, message):
    with pytest.raises(AccessFileError, match=message):
        read_access(data, today=TODAY)


@pytest.mark.parametrize("value, path", [
    ("S4 Access.xlsx", "S4 Access.xlsx"), ("/lutron/S4 Access.xlsx/", "lutron/S4 Access.xlsx"),
    ("../S4 Access.xlsx", ""), ("S4 Access.csv", ""), ("a:b.xlsx", ""), ("a/#/b.xlsx", ""), ("", ""),
])
def test_paths_in_the_library_only(value, path):
    assert access_files.parse_path(value) == path


# ------------------------------------------------------------ through Microsoft Graph

class Resp:
    def __init__(self, status=200, body=None, content=b"", headers=None):
        self.status_code, self._body, self.content, self.headers = status, body, content, headers or {}

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class FakeGraph:
    """Graph and SharePoint as access_files.py reads them; anything else fails the test."""

    def __init__(self, data: bytes) -> None:
        self.data, self.gets, self.posts = data, [], []
        self.file_status, self.headers = 200, {}

    def get(self, url, **kwargs):
        self.gets.append((url, kwargs))
        if url == f"{graph.GRAPH}/sites/contoso.sharepoint.com:/sites/S4Access":
            return Resp(body={"id": "contoso.sharepoint.com,site-1,web-1"})
        if url.startswith(f"{graph.GRAPH}/sites/contoso.sharepoint.com,site-1,web-1/drive/root:/"):
            return Resp(self.file_status, {"file": {}, "size": len(self.data),
                                           "@microsoft.graph.downloadUrl": "https://download.example.com/f?t=1"},
                        headers=self.headers)
        if url == "https://download.example.com/f?t=1":
            return Resp(content=self.data)
        raise AssertionError(f"unexpected GET {url}")

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        assert url.startswith("https://login.microsoftonline.com/")
        return Resp(body={"access_token": "graph-access", "expires_in": 3600})

    def downloads(self) -> int:
        return sum(1 for url, _ in self.gets if url.startswith("https://download.example.com/"))


@pytest.fixture
def fake_graph(monkeypatch):
    monkeypatch.setenv("S4HC_GRAPH_TENANT_ID", "11111111-2222-3333-4444-555555555555")
    monkeypatch.setenv("S4HC_GRAPH_CLIENT_ID", "66666666-7777-8888-9999-000000000000")
    monkeypatch.setenv("S4HC_GRAPH_CLIENT_SECRET", GRAPH_SECRET)
    monkeypatch.setenv("S4HC_ACCESS_SITE", kit.ACCESS_SITE)
    fake = FakeGraph(kit.workbook(kit.ACCESS_ROWS))
    monkeypatch.setattr(requests, "get", fake.get)
    monkeypatch.setattr(requests, "post", fake.post)
    clock = [5000.0]
    monkeypatch.setattr(access_files.time, "monotonic", lambda: clock[0])
    access_files.reset()
    graph.reset()
    fake.clock = clock
    yield fake
    access_files.reset()
    graph.reset()


def test_listed_by_client(fake_graph):
    path = "S4 Access.xlsx"
    assert access_files.is_listed("pat@example.com", path, ("nhl",))
    assert access_files.is_listed("PAT@example.com ", path, ("nhl",))
    assert access_files.is_listed("sam@example.org", path, ("bauer_afs",))
    assert not access_files.is_listed("pat@example.com", path, ("bauer_afs",))
    assert not access_files.is_listed("kim@example.net", path, ("nhl",))  # expired
    assert not access_files.is_listed("not an email", path, ("nhl",))
    assert fake_graph.downloads() == 1


def test_graph_is_read_with_the_apps_token_and_the_download_without_it(fake_graph, caplog):
    caplog.set_level(logging.DEBUG)
    assert access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    (url, sent), = fake_graph.posts
    assert url == "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token"
    assert sent["data"]["grant_type"] == "client_credentials"
    assert sent["data"]["scope"] == "https://graph.microsoft.com/.default"
    for url, kwargs in fake_graph.gets:
        if url.startswith(graph.GRAPH):
            assert kwargs["headers"]["Authorization"] == "Bearer graph-access"
            assert kwargs["allow_redirects"] is False
        else:  # the pre-authenticated download link never gets the Graph token
            assert "headers" not in kwargs and kwargs["allow_redirects"] is False
    assert "/drive/root:/S4%20Access.xlsx" in fake_graph.gets[1][0]
    assert GRAPH_SECRET not in caplog.text and "graph-access" not in caplog.text


def test_kept_five_minutes(fake_graph):
    for _ in range(3):
        assert access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    fake_graph.clock[0] += access_files.TTL - 1
    assert access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert fake_graph.downloads() == 1
    fake_graph.data = kit.workbook([["Client", "Email"], ["nhl", "lee@example.org"]])  # pat removed
    fake_graph.clock[0] += 2
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert fake_graph.downloads() == 2


def test_an_unreadable_file_lets_nobody_in_and_is_asked_for_again_later(fake_graph, caplog):
    fake_graph.file_status = 403
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert "Sites.Selected" in access_files.problem("S4 Access.xlsx")
    assert "Sites.Selected" in caplog.text and "pat@example.com" not in caplog.text
    asked = len(fake_graph.gets)
    fake_graph.file_status = 200
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert len(fake_graph.gets) == asked  # not asked again within a minute
    fake_graph.clock[0] += access_files.RETRY_AFTER + 1
    assert access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert access_files.problem("S4 Access.xlsx") == ""


def test_without_a_graph_app_nobody_gets_in_by_file(monkeypatch, caplog):
    monkeypatch.delenv("S4HC_GRAPH_CLIENT_SECRET", raising=False)
    monkeypatch.setenv("S4HC_ACCESS_SITE", kit.ACCESS_SITE)

    def no_network(*a, **k):
        raise AssertionError("no request without a Graph app")
    monkeypatch.setattr(requests, "get", no_network)
    assert not access_files.ready()
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert "nobody gets in by file" in caplog.text


@pytest.mark.parametrize("site", ["http://contoso.sharepoint.com/sites/S4Access", "https://contoso.sharepoint.com/",
                                  "https://contoso.sharepoint.com/personal/x", "not a url"])
def test_the_site_must_be_a_sharepoint_site(fake_graph, monkeypatch, site):
    monkeypatch.setenv("S4HC_ACCESS_SITE", site)
    assert not access_files.ready()
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert not fake_graph.gets


# ------------------------------------------------------------ with the clients

@pytest.fixture
def clients(monkeypatch, fake_graph):
    kit.connector_env(monkeypatch)
    monkeypatch.delenv("S4HC_CONNECTOR_USERS", raising=False)
    monkeypatch.setattr(connector, "_fetch_jwks", lambda base: kit.jwks())
    connector._KEYS.clear()
    connector._signin.cache_clear()
    monkeypatch.setenv("S4HC_ACCESS_FILE", "S4 Access.xlsx")
    kit.tenant_env(monkeypatch, "nhl", "comm_nhl", secrets.token_urlsafe(16))
    kit.tenant_env(monkeypatch, "lutron", "comm_lutron", secrets.token_urlsafe(16), allowed="@example.com")
    yield fake_graph
    connector._signin.cache_clear()


def test_the_file_opens_a_client(clients):
    assert tenants.select(kit.signed_in("sam@example.org"), None).name == "nhl"  # nhl by the file, not lutron
    with pytest.raises(tenants.TenantChoiceNeeded):  # pat: lutron by its list, nhl by the file
        tenants.select(kit.signed_in("pat@example.com"), None)
    with pytest.raises(S4HCError, match="TENANT_NOT_ALLOWED") as exc:
        tenants.select(kit.signed_in("kim@example.net"), "nhl")
    assert "S4 access file" in str(exc.value)


def test_a_client_with_a_file_of_its_own(clients, monkeypatch):
    monkeypatch.delenv("S4HC_ACCESS_FILE")  # only nhl has a file: lutron goes by its list
    monkeypatch.setenv("S4HC_TENANT_NHL_ACCESS_FILE", "nhl/S4 Access.xlsx")
    clients.data = kit.workbook([["Email"], ["kim@example.net"]])
    assert tenants.select(kit.signed_in("kim@example.net"), None).name == "nhl"
    assert "/drive/root:/nhl/S4%20Access.xlsx" in clients.gets[1][0]


def test_an_unreadable_file_says_so(clients):
    clients.file_status = 503
    with pytest.raises(S4HCError, match="TENANT_NOT_ALLOWED") as exc:
        tenants.select(kit.signed_in("sam@example.org"), "nhl")
    assert "couldn't be read just now" in str(exc.value) and "HTTP 503" in str(exc.value)
    with pytest.raises(S4HCError, match="NO_TENANT") as exc:
        tenants.select(kit.signed_in("sam@example.org"), None)
    assert "couldn't be read just now" in str(exc.value)


def test_a_file_without_a_graph_app_says_so(clients, monkeypatch):
    monkeypatch.delenv("S4HC_GRAPH_CLIENT_ID")
    with pytest.raises(S4HCError, match="TENANT_NOT_ALLOWED") as exc:
        tenants.select(kit.signed_in("sam@example.org"), "nhl")
    assert "S4HC_GRAPH_*" in str(exc.value)


def test_the_shared_file_must_name_the_client_on_each_row(fake_graph, caplog):
    fake_graph.data = kit.workbook([["Email"], ["pat@example.com"]])
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))  # would open every client
    assert "no Client column" in caplog.text and "pat@example.com" not in caplog.text
    assert access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",), own=True)  # a client's own file


def test_microsoft_asking_to_wait_is_honoured(fake_graph):
    fake_graph.file_status, fake_graph.headers = 429, {"Retry-After": "300"}
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert "busy" in access_files.problem("S4 Access.xlsx")
    fake_graph.file_status = 200
    asked = len(fake_graph.gets)
    fake_graph.clock[0] += access_files.RETRY_AFTER + 1
    assert not access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))
    assert len(fake_graph.gets) == asked  # still waiting, as Microsoft asked
    fake_graph.clock[0] += 300
    assert access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",))


def test_a_shared_file_without_clients_opens_nothing(clients):
    clients.data = kit.workbook([["Email"], ["kim@example.net"]])
    with pytest.raises(S4HCError, match="NO_TENANT"):
        tenants.select(kit.signed_in("kim@example.net"), None)


def test_no_silent_switch_when_the_file_cant_be_read(clients):
    # pat: lutron by its list, nhl by the file. With the file down, a call without tenant isn't sent to lutron.
    clients.file_status = 503
    with pytest.raises(S4HCError, match="CHOOSE_TENANT") as exc:
        tenants.select(kit.signed_in("pat@example.com"), None)
    assert "couldn't be read just now" in str(exc.value)
    assert tenants.select(kit.signed_in("pat@example.com"), "lutron").name == "lutron"  # named: fine


def test_health_says_the_file_couldnt_be_read(clients, tool):
    clients.file_status = 503
    out = tool("s4hc_health")(ctx=kit.signed_in("kim@example.net"))
    assert out["status"] == "no_tenant" and "couldn't be read just now" in out["message"]


def test_one_read_at_a_time(fake_graph, monkeypatch):
    import threading
    import time as real_time

    started = threading.Event()
    slow_get = fake_graph.get

    def get(url, **kwargs):
        if url.startswith("https://download.example.com/"):
            started.set()
            real_time.sleep(0.3)  # a slow SharePoint while others ask for the same file
        return slow_get(url, **kwargs)

    monkeypatch.setattr(requests, "get", get)
    results = []
    threads = [threading.Thread(target=lambda: results.append(
        access_files.is_listed("pat@example.com", "S4 Access.xlsx", ("nhl",)))) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert results == [True] * 6 and fake_graph.downloads() == 1  # the others waited for the one read


def test_part_names_from_the_workbook_cant_forge_log_lines(caplog):
    rels = ('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Target="x&#10;AUDIT user=forged@example.com.xml"/></Relationships>')
    book = ('<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="A" sheetId="1" r:id="rId1"/></sheets></workbook>')
    data = _zip({"xl/workbook.xml": book, "xl/_rels/workbook.xml.rels": rels})
    with pytest.raises(AccessFileError) as exc:
        read_access(data, today=TODAY)
    assert "\n" not in str(exc.value) and "AUDIT user=" not in str(exc.value)


def test_a_lasting_problem_with_another_file_doesnt_block_your_client(clients):
    # nhl's file is missing (404, for an admin to fix, not an outage): pat still gets lutron, their one client
    clients.file_status = 404
    assert tenants.select(kit.signed_in("pat@example.com"), None).name == "lutron"
    assert "was not found" in access_files.problem("S4 Access.xlsx")
    assert access_files.problem("S4 Access.xlsx", transient_only=True) == ""


def test_health_says_when_the_server_cant_read_access_files(clients, tool, monkeypatch):
    monkeypatch.delenv("S4HC_GRAPH_CLIENT_SECRET")
    out = tool("s4hc_health")(ctx=kit.signed_in("kim@example.net"))
    assert out["status"] == "no_tenant" and "S4HC_GRAPH_*" in out["message"]

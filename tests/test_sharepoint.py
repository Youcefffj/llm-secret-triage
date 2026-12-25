import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from secret_triage import pipeline, registry, workspace
from secret_triage.models import read_jsonl
from secret_triage.sources import sharepoint

SITE = "https://corp.sharepoint.com/sites/Finance"


@pytest.fixture
def graph(monkeypatch):
    """A made-up Entra ID and Microsoft Graph: one site, one library, a folder it can't list."""
    state = {"tokens": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            wrong = form["client_secret"] != ["s3cret"]
            if self.path != "/corp.onmicrosoft.com/oauth2/v2.0/token" or wrong:
                return self.reply(401, {"error": "invalid_client"})
            state["tokens"] += 1
            return self.reply(200, {"access_token": "graph-token", "expires_in": 3600})

        def do_GET(self):
            url = urlparse(self.path)
            base = f"http://127.0.0.1:{self.server.server_port}"
            if url.path.startswith("/dl/"):  # a download address: no token needed
                files = {"/dl/a": b"mot de passe : Welcome1!", "/dl/b": b"x"}
                return self.reply(200, files[url.path])
            if self.headers.get("Authorization") != "Bearer graph-token":
                return self.reply(401, {"error": "no token"})
            docs = f"{SITE}/Shared Documents"
            routes = {
                "/sites/corp.sharepoint.com:/sites/Finance": {"id": "s1", "displayName": "Finance"},
                "/sites/s1/drives": {"value": [{"id": "d1", "webUrl": f"{SITE}/Shared Documents"}]},
                "/drives/d1/items/root/children": {"value": [
                    {"id": "f1", "name": "Compta", "folder": {}, "webUrl": f"{docs}/Compta"},
                    {"id": "f2", "name": "RH", "folder": {}, "webUrl": f"{docs}/RH"},
                ]},
                "/drives/d1/items/f1/children": {"value": [
                    {"id": "a", "name": "acces.txt", "file": {}, "size": 24,
                     "webUrl": f"{SITE}/Shared Documents/Compta/acces.txt",
                     "createdBy": {"user": {"displayName": "Lea Roux", "email": "lea@corp.fr"}},
                     "lastModifiedBy": {"application": {"displayName": "Sync"}},
                     "lastModifiedDateTime": "2026-11-02T09:14:00Z",
                     "@microsoft.graph.downloadUrl": f"{base}/dl/a"},
                ], "@odata.nextLink": f"{base}/drives/d1/items/f1/children?page=2"},
            }
            if url.path == "/drives/d1/items/f1/children" and "page=2" in url.query:
                return self.reply(200, {"value": [
                    {"id": "b", "name": "notes.txt", "file": {}, "size": 1,
                     "webUrl": f"{SITE}/Shared Documents/Compta/notes.txt",
                     "@microsoft.graph.downloadUrl": f"{base}/dl/b"},
                ]})
            if url.path == "/drives/d1/items/f2/children":
                return self.reply(403, {"error": "accessDenied"})
            if url.path in routes:
                return self.reply(200, routes[url.path])
            return self.reply(404, {"error": "itemNotFound"})

        def reply(self, status, body):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_port}"
    monkeypatch.setattr(sharepoint, "LOGIN", base)
    monkeypatch.setattr(sharepoint, "GRAPH", base)
    yield state
    httpd.shutdown()


def test_the_application_logs_in_and_finds_the_site(graph):
    found = sharepoint.check(SITE, "corp.onmicrosoft.com", "app-id", "s3cret")
    assert found == sharepoint.Reach(True, "ok", "Finance (1)")
    assert sharepoint.check(SITE, "corp.onmicrosoft.com", "app-id", "wrong").reason == "auth"
    assert sharepoint.check(SITE, "", "app-id", "s3cret").reason == "auth"
    missing = sharepoint.check(SITE + "/nope", "corp.onmicrosoft.com", "app-id", "s3cret")
    assert missing.reason == "not-sharepoint"
    assert sharepoint.check("https://intranet.corp/x", "t", "a", "s").reason == "not-sharepoint"


def test_a_machine_just_started_still_asks_for_a_token(graph, monkeypatch):
    # the monotonic clock counts from boot: a few seconds in, the first token is still fetched
    monkeypatch.setattr(sharepoint.time, "monotonic", lambda: 5.0)
    assert sharepoint.check(SITE, "corp.onmicrosoft.com", "app-id", "s3cret").ok
    assert graph["tokens"] == 1


def test_every_file_of_every_library_is_read_and_a_locked_folder_listed(graph, fake_betterleaks):
    scan = pipeline.run(sharepoint.walk(SITE, "corp.onmicrosoft.com", "app-id", "s3cret"))

    (found,) = scan.candidates
    assert found.path == f"{SITE}/Shared Documents/Compta/acces.txt"
    # a change made by an application, not a person: no one to warn for it, nothing breaks
    assert found.about == {
        "created_by": "Lea Roux <lea@corp.fr>", "modified_at": "2026-11-02T09:14:00Z"
    }
    assert scan.read == 2  # the second page of the folder too
    (locked,) = scan.unread
    assert (locked.path, locked.reason) == (f"{SITE}/Shared Documents/RH", pipeline.CANNOT_OPEN)
    assert graph["tokens"] == 1  # one token for the whole walk


def test_a_saved_site_scans_with_its_secret_from_the_keychain(graph, keychain, fake_betterleaks):
    source = registry.add_source(
        "Finance", "sharepoint", SITE, username="app-id", password="s3cret",
        tenant="corp.onmicrosoft.com",
    )
    assert "s3cret" not in json.dumps(registry.sources()[0].__dict__)
    assert registry.check("sharepoint", SITE, "app-id", "s3cret", "corp.onmicrosoft.com").ok

    out, _ = workspace.scan(SITE, kind="sharepoint", source=source)
    assert [c.match for c in read_jsonl(out)] == ["Welcome1!"]
    assert workspace.info(out).location == SITE

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from secret_triage import pipeline, registry, workspace
from secret_triage.models import read_jsonl
from secret_triage.sources import confluence, web

TOKEN = "made-up-token"
PAGE_V3 = (
    "<p>Accès serveur</p><table><tr><th>Compte</th><th>Mot de passe</th></tr>"
    "<tr><td>admin</td><td>Welcome1!</td></tr></table>"
)
PAGE_V2 = "<p>Accès serveur</p><p>Ancien mot de passe : Hiver-2023</p>"


@pytest.fixture
def server():
    """A made-up Confluence: one space, a page with history, a blog post, a comment, a file."""
    state = {"broken": set(), "requests": []}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            url = urlparse(self.path)
            query = {k: v[-1] for k, v in parse_qs(url.query).items()}
            state["requests"].append(url.path)
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                return self.reply(401, {"message": "no"})
            base = f"http://127.0.0.1:{self.server.server_port}"
            if url.path == "/rest/api/user/current":
                return self.reply(200, {"type": "known", "displayName": "Audit Bot"})
            if url.path == "/rest/api/space":
                return self.reply(200, {"results": [{"key": "IT"}], "_links": {"base": base}})
            if url.path == "/rest/api/content/search":
                cql = query["cql"]
                kinds = ("attachment", "comment")
                kind = next((k for k in kinds if k in cql), "page")
                if kind in state["broken"]:
                    return self.reply(500, {"message": "boom"})
                return self.reply(200, self.search(kind, int(query.get("start", 0)), base))
            if url.path == "/rest/api/content/1" and query.get("status") == "historical":
                if query["version"] == "1":
                    return self.reply(500, {"message": "gone"})
                return self.reply(200, {"body": {"storage": {"value": PAGE_V2}}})
            if url.path == "/download/attachments/1/comptes.csv":
                return self.reply(200, b"login;mot de passe\nsvc;Marseille13!\n", "text/csv")
            return self.reply(404, {"message": "not here"})

        def search(self, kind, start, base):
            if kind == "page":
                items = [
                    {"id": "1", "type": "page", "_links": {"webui": "/spaces/IT/pages/1/Serveurs"},
                     "version": {"number": 3, "when": "2026-11-02T09:14:00.000Z",
                                 "by": {"displayName": "Paul Martin", "email": "paul@corp.fr"}},
                     "history": {"createdBy": {"displayName": "Lea Roux", "email": ""}},
                     "body": {"storage": {"value": PAGE_V3}}},
                    {"id": "2", "type": "blogpost", "_links": {"webui": "/spaces/IT/blog/2"},
                     "version": {"number": 1}, "body": {"storage": {"value": "<p>rien</p>"}}},
                ]
                # one result a page, to follow the `next` links
                page = {"results": items[start:start + 1], "_links": {"base": base}}
                if start + 1 < len(items):
                    page["_links"]["next"] = f"/rest/api/content/search?cql=x&start={start + 1}"
                return page
            if kind == "comment":
                return {"results": [{
                    "id": "7", "body": {"storage": {"value": "<p>MDP wifi : Bonjour2025</p>"}},
                    "history": {"createdBy": {"username": "jdupont"}},
                    "container": {"_links": {"webui": "/spaces/IT/pages/1/Serveurs"}},
                }], "_links": {"base": base}}
            return {"results": [{
                "id": "9", "title": "comptes.csv",
                "_links": {"download": "/download/attachments/1/comptes.csv?version=1"},
                "extensions": {"fileSize": 40},
                "history": "not what Confluence sends", "version": {"by": None},
                "container": {"_links": {"webui": "/spaces/IT/pages/1/Serveurs"}},
            }], "_links": {"base": base}}

        def reply(self, status, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", state
    httpd.shutdown()


def read(source_file):
    with source_file.open() as handle:
        return handle.read().decode("utf-8")


def test_a_check_says_as_whom_or_why_not(server):
    base, _ = server
    assert confluence.check(base, "", TOKEN) == confluence.Reach(True, "ok", "Audit Bot")
    assert confluence.check(base, "", "wrong").reason == "auth"
    assert confluence.check(base + "/nothing-here", "", TOKEN).reason == "not-confluence"
    assert confluence.check("http://127.0.0.1:9", "", TOKEN).reason == "unreachable"
    assert confluence.check("confluence.corp", "", TOKEN).reason == "not-confluence"


def test_cloud_logs_in_with_an_email_and_a_token_data_center_with_a_token_alone():
    cloud = web.Api("https://corp.atlassian.net/wiki", "me@corp.com", "tok", missing="x")
    assert cloud.auth == "Basic " + base64.b64encode(b"me@corp.com:tok").decode()
    assert web.Api("https://wiki.corp", "", "tok", missing="x").auth == "Bearer tok"


def test_every_kind_of_content_of_every_space_is_read(server):
    base, _ = server
    files = {f.path.removeprefix(base): f for f in confluence.walk(base, "", TOKEN)}

    assert list(files) == [
        "/spaces/IT/pages/1/Serveurs#page",
        "/spaces/IT/pages/1/Serveurs#history",
        "/spaces/IT/blog/2#page",
        "/spaces/IT/pages/1/Serveurs#comment-7",
        "/spaces/IT/pages/1/Serveurs/attachments/comptes.csv",
    ]
    assert "Mot de passe: Welcome1!" in read(files["/spaces/IT/pages/1/Serveurs#page"])
    # what the page no longer shows, and nothing it still shows
    assert read(files["/spaces/IT/pages/1/Serveurs#history"]) == (
        "--- version 2 ---\nAncien mot de passe : Hiver-2023"
    )
    assert read(files["/spaces/IT/pages/1/Serveurs#comment-7"]) == "MDP wifi : Bonjour2025"
    assert "Marseille13!" in read(files["/spaces/IT/pages/1/Serveurs/attachments/comptes.csv"])

    # who made it and who changed it last, as far as Confluence says
    page = {"created_by": "Lea Roux", "modified_by": "Paul Martin <paul@corp.fr>",
            "modified_at": "2026-11-02T09:14:00.000Z"}
    assert files["/spaces/IT/pages/1/Serveurs#page"].about == page
    assert files["/spaces/IT/pages/1/Serveurs#history"].about == page
    assert files["/spaces/IT/pages/1/Serveurs#comment-7"].about == {"created_by": "jdupont"}
    assert files["/spaces/IT/blog/2#page"].about == {}  # nothing said, nothing waits
    assert files["/spaces/IT/pages/1/Serveurs/attachments/comptes.csv"].about == {}


def test_only_the_spaces_asked_for_are_read(server):
    base, state = server
    list(confluence.walk(base, "", TOKEN, scope="IT"))
    assert "/rest/api/space" not in state["requests"]


# the in-house tool stopped a whole space on one error, and marked it done
def test_an_error_on_one_kind_of_content_leaves_the_rest_read(server, fake_betterleaks):
    base, state = server
    state["broken"].add("comment")
    scan = pipeline.run(confluence.walk(base, "", TOKEN))

    (unread,) = scan.unread
    assert unread.path.endswith("/spaces/IT#comments")
    assert unread.reason == pipeline.CANNOT_OPEN
    assert scan.read == 4  # the pages, the history, the blog post, the attachment


def test_a_saved_confluence_scans_with_its_token_from_the_keychain(
    server, keychain, fake_betterleaks
):
    base, _ = server
    source = registry.add_source("Wiki", "confluence", base, password=TOKEN, scope="IT")
    assert registry.check("confluence", base, "", registry.password(source)).detail == "Audit Bot"

    out, scan = workspace.scan(base, kind="confluence", source=source)

    assert scan.unread == []
    found = [c.path.removeprefix(base) for c in read_jsonl(out)]
    assert found == ["/spaces/IT/pages/1/Serveurs#page"]
    assert workspace.info(out).location == base

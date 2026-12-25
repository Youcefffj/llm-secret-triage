import io
import json
import shutil
import subprocess
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from secret_triage import registry, workspace
from secret_triage.models import read_jsonl
from secret_triage.sources import bitbucket, web
from secret_triage.sources import git as git_source

needs_git_and_betterleaks = pytest.mark.skipif(
    shutil.which("git") is None or shutil.which("betterleaks") is None,
    reason="git and betterleaks are needed",
)


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://bitbucket.corp/scm/it/deploy.git", "it/deploy"),
        ("git@github.com:corp/infra.git", "corp/infra"),
        ("ssh://git@bitbucket.corp:7999/it/deploy.git", "it/deploy"),
        ("/home/me/repos/tools", "repos/tools"),
        ("C:\\repos\\tools", "repos/tools"),
    ],
)
def test_a_repository_is_named_by_its_owner_and_name(url, expected):
    assert git_source.label(url) == expected


@pytest.mark.parametrize(
    "stderr, reason",
    [
        ("fatal: Authentication failed for 'https://x'", "auth"),
        ("remote: Repository not found.", "missing"),
        ("fatal: '/x' does not appear to be a git repository", "missing"),
        ("fatal: unable to access 'https://x/': Could not resolve host: x", "unreachable"),
        ("SSL certificate problem: unable to get local issuer certificate", "tls"),
        ("fatal: something else", "git-error"),
    ],
)
def test_git_errors_are_told_apart(stderr, reason):
    assert git_source._reason(stderr) == reason


# the token rides in git's environment as a header: never on the command line
def test_the_token_never_reaches_the_command_line(monkeypatch):
    seen = []

    def run(command, **kwargs):
        seen.append((command, kwargs["env"]))
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(git_source.subprocess, "run", run)
    git_source.check("https://bitbucket.corp/scm/it/deploy.git", "", "s3cret-token")
    git_source.check("https://bitbucket.org/corp/deploy.git", "me", "s3cret-token")

    for command, _ in seen:
        assert not any("s3cret" in part for part in command)
    assert seen[0][1]["GIT_CONFIG_VALUE_0"] == "Authorization: Bearer s3cret-token"
    assert seen[1][1]["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic ")
    assert seen[0][1]["GIT_TERMINAL_PROMPT"] == "0"


def git(repo, *args):
    who = ["-c", "user.name=test", "-c", "user.email=test@example.com"]
    subprocess.run(["git", "-C", str(repo), *who, *args], check=True, capture_output=True)


def docx_with(text):
    ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    paragraph = f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"
    body = f'<w:document xmlns:w="{ns}"><w:body>{paragraph}</w:body></w:document>'
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/document.xml", body)
    return buffer.getvalue()


@pytest.fixture
def repo(tmp_path):
    """A repository whose history holds what its latest commit no longer shows."""
    repo = tmp_path / "deploy"
    repo.mkdir()
    git(repo, "init", "--quiet", "--initial-branch=main")
    (repo / "deploy.ps1").write_text('$password = "Welcome1!"\n')
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "deploy script")
    (repo / "deploy.ps1").write_text("$password = $env:DEPLOY_PASSWORD\n")
    (repo / "comptes.docx").write_bytes(docx_with("Mot de passe : Marseille13!"))
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "no more password in the script")
    git(repo, "checkout", "--quiet", "-b", "old-tests")
    (repo / "test.env").write_text("DB_PASSWORD=Soleil2024\n")
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "tests")
    git(repo, "checkout", "--quiet", "main")
    return repo


@needs_git_and_betterleaks
def test_a_local_repository_answers_its_check(repo, tmp_path):
    assert git_source.check(str(repo), "", None) == git_source.Reach(True, "ok", "2")
    assert git_source.check(str(tmp_path / "nowhere"), "", None).reason == "missing"


@needs_git_and_betterleaks
def test_the_whole_history_and_the_documents_are_read(repo, tmp_path, monkeypatch):
    clones = tmp_path / "clones"
    clones.mkdir()
    monkeypatch.setattr(workspace.tempfile, "tempdir", str(clones))

    out, _ = workspace.scan(str(repo), kind="git")

    name = git_source.label(str(repo))
    found = {(c.path.split("@")[0].removeprefix(name + "/"), c.match) for c in read_jsonl(out)}
    assert found == {
        ("deploy.ps1", "Welcome1!"),  # removed since, still in the history
        ("deploy.ps1", "$env:DEPLOY_PASSWORD"),  # a pointer, not a value: the model's to set aside
        ("test.env", "Soleil2024"),  # on another branch
        ("comptes.docx", "Marseille13!"),  # a document: read from the checkout
    }
    script = next(c for c in read_jsonl(out) if c.match == "Welcome1!")
    assert script.source == "git"
    assert '$password = "Welcome1!"' in script.context  # the file as it was in that commit
    # who committed it, and which commit: the people to warn
    assert script.about["created_by"] == "test <test@example.com>"
    assert script.path.endswith("@" + script.about["commit"][:8]) and script.about["added_at"]
    assert workspace.info(out).location == str(repo)
    assert list(clones.iterdir()) == []  # every clone deleted


class BitbucketHandler(BaseHTTPRequestHandler):
    """A made-up Bitbucket Data Center: two projects, one repository on a second page."""

    def do_GET(self):
        url = urlparse(self.path)
        start = int(parse_qs(url.query).get("start", ["0"])[0])
        base = f"http://127.0.0.1:{self.server.server_port}"

        def repo(project, slug):
            https = f"{base.replace('//', '//me@')}/scm/{project.lower()}/{slug}.git"
            clone = [{"name": "http", "href": https}, {"name": "ssh", "href": f"ssh://x/{slug}.git"}]
            return {"slug": slug, "project": {"key": project}, "links": {"clone": clone}}

        if self.headers.get("Authorization") != "Bearer tok":
            body, status = {"errors": []}, 401
        elif url.path == "/rest/api/1.0/repos":
            pages = [[repo("IT", "deploy")], [repo("FIN", "ledger")]]
            body = {"values": pages[start], "isLastPage": start == 1, "nextPageStart": start + 1}
            status = 200
        elif url.path == "/rest/api/1.0/projects/IT/repos":
            body, status = {"values": [repo("IT", "deploy")], "isLastPage": True}, 200
        else:
            body, status = {"errors": []}, 404
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def bitbucket_server():
    httpd = HTTPServer(("127.0.0.1", 0), BitbucketHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_a_data_center_lists_its_repositories_page_by_page(bitbucket_server):
    found = bitbucket.repositories(bitbucket_server, "", "tok")
    assert [r.label for r in found] == ["IT/deploy", "FIN/ledger"]
    # the clone link loses the name Bitbucket wrote in it: the header says who it is
    assert found[0].clone_url == f"{bitbucket_server}/scm/it/deploy.git"
    scoped = bitbucket.repositories(bitbucket_server, "", "tok", scope="IT")
    assert [r.label for r in scoped] == ["IT/deploy"]
    assert bitbucket.check(bitbucket_server, "", "wrong").reason == "auth"


def test_bitbucket_cloud_lists_a_workspace(monkeypatch):
    pages = {
        "/2.0/repositories/corp": {"values": [{"full_name": "corp/infra", "links": {"clone": [
            {"name": "https", "href": "https://me@bitbucket.org/corp/infra.git"}]}}],
            "next": "https://api.bitbucket.org/2.0/repositories/corp?page=2"},
        "https://api.bitbucket.org/2.0/repositories/corp?page=2": {"values": []},
    }
    monkeypatch.setattr(web.Api, "get", lambda self, path, params=None: pages[path])
    (found,) = bitbucket.repositories("https://bitbucket.org/corp", "me@corp.com", "tok")
    assert (found.label, found.clone_url) == ("corp/infra", "https://bitbucket.org/corp/infra.git")


def test_git_and_bitbucket_sources_are_checked_by_kind(monkeypatch):
    monkeypatch.setattr(registry.git_source, "check", lambda *a: git_source.Reach(True, "ok", "3"))
    assert registry.check("git", "https://x/y.git").detail == "3"

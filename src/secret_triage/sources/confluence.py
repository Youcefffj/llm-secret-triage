"""Confluence as a source: every page, blog post, comment, attachment, and what page history keeps.

Cloud (https://company.atlassian.net/wiki, an email and an API token) or Data
Center (https://confluence.company.com, a personal access token), through the
REST API. TLS is always checked: a company CA goes in SSL_CERT_FILE. A proxy is
taken from HTTPS_PROXY, as urllib does.

Each page becomes one text; its previous versions become a second one holding
only the lines that are gone from the current page, since a password deleted
from a page stays in its history. An error on one page, or one kind of content,
is listed as unread and the rest of the space goes on.
"""

import base64
import io
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from functools import partial
from typing import NoReturn

from .. import extract
from . import SourceFile

# previous versions of a page read for what was removed: the latest ones first
MAX_VERSIONS = 20
_PAGE = 25
_TIMEOUT = 60
# the scan refuses files over 50 MB anyway: a byte more says it was over
_MAX_DOWNLOAD = 50 * 1024 * 1024


class ConfluenceError(OSError):
    """A request that got no usable answer. `reason` is a key the page translates."""

    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Reach:
    ok: bool
    reason: str     # ok, auth, not-confluence, tls, unreachable
    detail: str     # ok: who the token logs in as


class Client:
    """The REST API of one Confluence, with one account."""

    def __init__(self, base_url: str, username: str, token: str | None):
        self.base = base_url.strip().rstrip("/")
        if not self.base.startswith(("https://", "http://")):
            raise ConfluenceError("not-confluence", f"not a web address: {base_url!r}")
        if username:  # Cloud: an email and an API token
            pair = f"{username}:{token or ''}".encode()
            self.auth = "Basic " + base64.b64encode(pair).decode()
        else:  # Data Center: a personal access token
            self.auth = f"Bearer {token or ''}"

    def url(self, path: str) -> str:
        return path if path.startswith(("https://", "http://")) else self.base + path

    def open(self, path: str, params: dict | None = None):
        """The response to a GET, retried when Confluence says to slow down."""
        address = self.url(path)
        if params:
            address += ("&" if "?" in address else "?") + urllib.parse.urlencode(params)
        request = urllib.request.Request(
            address, headers={"Authorization": self.auth, "Accept": "application/json"}
        )
        for attempt in range(4):
            try:
                return urllib.request.urlopen(request, timeout=_TIMEOUT)
            except urllib.error.HTTPError as error:
                if error.code in (429, 503) and attempt < 3:
                    time.sleep(min(float(error.headers.get("Retry-After") or 2**attempt), 30))
                    continue
                if error.code in (401, 403):
                    raise ConfluenceError("auth", f"HTTP {error.code} on {path}") from error
                if error.code == 404:
                    raise ConfluenceError("not-confluence", f"HTTP 404 on {address}") from error
                raise ConfluenceError("unreachable", f"HTTP {error.code} on {path}") from error
            except urllib.error.URLError as error:
                if isinstance(error.reason, ssl.SSLCertVerificationError):
                    raise ConfluenceError("tls", str(error.reason)) from error
                raise ConfluenceError("unreachable", str(error.reason)) from error
            except (TimeoutError, OSError) as error:
                raise ConfluenceError("unreachable", str(error)) from error
        raise ConfluenceError("unreachable", f"still told to slow down on {path}")

    def get(self, path: str, params: dict | None = None) -> dict:
        with self.open(path, params) as response:
            try:
                return json.load(response)
            except ValueError as error:
                raise ConfluenceError("not-confluence", f"no JSON from {path}") from error

    def paged(self, path: str, params: dict) -> Iterator[dict]:
        """Every result of a listing, following its `next` links."""
        page = self.get(path, params)
        while True:
            yield from page.get("results", [])
            following = (page.get("_links") or {}).get("next")
            if not following:
                return
            base = (page.get("_links") or {}).get("base") or self.base
            page = self.get(base.rstrip("/") + following)

    def web(self, item: dict) -> str:
        """The address a person opens to see `item`."""
        return self.base + ((item.get("_links") or {}).get("webui") or f"/pages/{item.get('id')}")


def check(base_url: str, username: str, token: str | None) -> Reach:
    """Log in and say as whom: the first thing a scan does."""
    try:
        client = Client(base_url, username, token)
        user = client.get("/rest/api/user/current")
    except ConfluenceError as error:
        return Reach(False, error.reason, error.detail)
    if user.get("type") == "anonymous" or not (user.get("displayName") or user.get("username")):
        return Reach(False, "auth", "the token logs in as nobody")
    return Reach(True, "ok", user.get("displayName") or user.get("username"))


def walk(base_url: str, username: str, token: str | None, scope: str = "") -> Iterator[SourceFile]:
    """Every space in `scope` (space keys, comma-separated), or every space the account sees."""
    client = Client(base_url, username, token)
    keys = [key.strip() for key in scope.split(",") if key.strip()]
    if not keys:
        try:
            keys = [space["key"] for space in client.paged("/rest/api/space", {"limit": 100})]
        except ConfluenceError as error:
            yield _failed(client.base, error)
            return
    for key in keys:
        yield from _space(client, key)


def _space(client: Client, key: str) -> Iterator[SourceFile]:
    search = "/rest/api/content/search"
    # pages and blog posts, then comments, then attachments: an error on one kind
    # is listed, and the next kind is read all the same
    try:
        for item in client.paged(search, {
            "cql": f'space="{key}" and type in (page, blogpost)',
            "expand": "body.storage,version",
            "limit": _PAGE,
        }):
            address = client.web(item)
            body = ((item.get("body") or {}).get("storage") or {}).get("value", "")
            yield _text(f"{address}#page", extract.storage_text(body))
            version = (item.get("version") or {}).get("number", 1)
            if version > 1:
                yield SourceFile(
                    f"{address}#history", 0, partial(_history, client, item["id"], version, body)
                )
    except ConfluenceError as error:
        yield _failed(f"{client.base}/spaces/{key}#pages", error)
    try:
        for item in client.paged(search, {
            "cql": f'space="{key}" and type=comment',
            "expand": "body.storage,container",
            "limit": _PAGE,
        }):
            body = ((item.get("body") or {}).get("storage") or {}).get("value", "")
            page = client.web(item.get("container") or item)
            yield _text(f"{page}#comment-{item.get('id')}", extract.storage_text(body))
    except ConfluenceError as error:
        yield _failed(f"{client.base}/spaces/{key}#comments", error)
    try:
        for item in client.paged(search, {
            "cql": f'space="{key}" and type=attachment',
            "expand": "container,version",
            "limit": _PAGE,
        }):
            page = client.web(item.get("container") or item)
            download = (item.get("_links") or {}).get("download")
            size = (item.get("extensions") or {}).get("fileSize") or 0
            path = f"{page}/attachments/{item.get('title', 'attachment')}"
            if download:
                yield SourceFile(path, int(size), partial(_download, client, download))
    except ConfluenceError as error:
        yield _failed(f"{client.base}/spaces/{key}#attachments", error)


def _history(client: Client, page_id: str, version: int, current: str) -> io.BytesIO:
    """The lines previous versions had and the current page no longer has, version by version."""
    seen = set(extract.storage_text(current).splitlines())
    parts = []
    for number in range(version - 1, max(version - 1 - MAX_VERSIONS, 0), -1):
        try:
            old = client.get(
                f"/rest/api/content/{page_id}",
                {"status": "historical", "version": number, "expand": "body.storage"},
            )
        except ConfluenceError:
            continue  # a version that won't come back: the others still do
        body = ((old.get("body") or {}).get("storage") or {}).get("value", "")
        gone = [line for line in extract.storage_text(body).splitlines() if line not in seen]
        seen.update(gone)
        if gone:
            parts.append(f"--- version {number} ---\n" + "\n".join(gone))
    return io.BytesIO("\n".join(parts).encode("utf-8"))


def _download(client: Client, address: str) -> io.BytesIO:
    """An attachment, read whole: a zip must be seekable to be opened like a folder."""
    with client.open(address) as response:
        return io.BytesIO(response.read(_MAX_DOWNLOAD + 1))


def _text(path: str, text: str) -> SourceFile:
    data = text.encode("utf-8")
    return SourceFile(path, len(data), partial(io.BytesIO, data))


def _failed(path: str, error: ConfluenceError) -> SourceFile:
    return SourceFile(path, 0, partial(_fail, error))


def _fail(error: ConfluenceError) -> NoReturn:
    raise error

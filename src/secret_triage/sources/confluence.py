"""Confluence as a source: every page, blog post, comment, attachment, and what page history keeps.

Cloud (https://company.atlassian.net/wiki, an email and an API token) or Data
Center (https://confluence.company.com, a personal access token), through the
REST API (see `web` for TLS, proxies and how the token is sent).

Each page becomes one text; its previous versions become a second one holding
only the lines that are gone from the current page, since a password deleted
from a page stays in its history. An error on one page, or one kind of content,
is listed as unread and the rest of the space goes on.

Who made each page, comment or attachment and who changed it last go with it,
as far as Confluence says (an e-mail address only shows where the site lets it).
"""

import io
from collections.abc import Iterator
from dataclasses import dataclass
from functools import partial
from typing import NoReturn

from .. import extract
from . import CREATED_BY, MODIFIED_AT, MODIFIED_BY, SourceFile, known, person, web

# previous versions of a page read for what was removed: the latest ones first
MAX_VERSIONS = 20
_PAGE = 25
# the scan refuses files over 50 MB anyway: a byte more says it was over
_MAX_DOWNLOAD = 50 * 1024 * 1024


@dataclass(frozen=True)
class Reach:
    ok: bool
    reason: str     # ok, auth, not-confluence, tls, unreachable
    detail: str     # ok: who the token logs in as


def _api(base_url: str, username: str, token: str | None) -> web.Api:
    return web.Api(base_url, username, token, missing="not-confluence")


def _paged(api: web.Api, path: str, params: dict) -> Iterator[dict]:
    """Every result of a listing, following its `next` links."""
    page = api.get(path, params)
    while True:
        yield from page.get("results", [])
        following = (page.get("_links") or {}).get("next")
        if not following:
            return
        base = (page.get("_links") or {}).get("base") or api.base
        page = api.get(base.rstrip("/") + following)


def _web(api: web.Api, item: dict) -> str:
    """The address a person opens to see `item`."""
    return api.base + ((item.get("_links") or {}).get("webui") or f"/pages/{item.get('id')}")


def check(base_url: str, username: str, token: str | None) -> Reach:
    """Log in and say as whom: the first thing a scan does."""
    try:
        user = _api(base_url, username, token).get("/rest/api/user/current")
    except web.WebError as error:
        return Reach(False, error.reason, error.detail)
    if user.get("type") == "anonymous" or not (user.get("displayName") or user.get("username")):
        return Reach(False, "auth", "the token logs in as nobody")
    return Reach(True, "ok", user.get("displayName") or user.get("username"))


def walk(base_url: str, username: str, token: str | None, scope: str = "") -> Iterator[SourceFile]:
    """Every space in `scope` (space keys, comma-separated), or every space the account sees."""
    api = _api(base_url, username, token)
    keys = [key.strip() for key in scope.split(",") if key.strip()]
    if not keys:
        try:
            keys = [space["key"] for space in _paged(api, "/rest/api/space", {"limit": 100})]
        except web.WebError as error:
            yield _failed(api.base, error)
            return
    for key in keys:
        yield from _space(api, key)


def _space(api: web.Api, key: str) -> Iterator[SourceFile]:
    search = "/rest/api/content/search"
    # pages and blog posts, then comments, then attachments: an error on one kind
    # is listed, and the next kind is read all the same
    try:
        for item in _paged(api, search, {
            "cql": f'space="{key}" and type in (page, blogpost)',
            "expand": "body.storage,version,history",
            "limit": _PAGE,
        }):
            address = _web(api, item)
            body = ((item.get("body") or {}).get("storage") or {}).get("value", "")
            about = _about(item)
            yield _text(f"{address}#page", extract.storage_text(body), about)
            version = (item.get("version") or {}).get("number", 1)
            if version > 1:
                yield SourceFile(
                    f"{address}#history",
                    0,
                    partial(_history, api, item["id"], version, body),
                    about,
                )
    except web.WebError as error:
        yield _failed(f"{api.base}/spaces/{key}#pages", error)
    try:
        for item in _paged(api, search, {
            "cql": f'space="{key}" and type=comment',
            "expand": "body.storage,container,version,history",
            "limit": _PAGE,
        }):
            body = ((item.get("body") or {}).get("storage") or {}).get("value", "")
            page = _web(api, item.get("container") or item)
            text = extract.storage_text(body)
            yield _text(f"{page}#comment-{item.get('id')}", text, _about(item))
    except web.WebError as error:
        yield _failed(f"{api.base}/spaces/{key}#comments", error)
    try:
        for item in _paged(api, search, {
            "cql": f'space="{key}" and type=attachment',
            "expand": "container,version,history",
            "limit": _PAGE,
        }):
            page = _web(api, item.get("container") or item)
            download = (item.get("_links") or {}).get("download")
            size = (item.get("extensions") or {}).get("fileSize") or 0
            path = f"{page}/attachments/{item.get('title', 'attachment')}"
            if download:
                yield SourceFile(path, int(size), partial(_download, api, download), _about(item))
    except web.WebError as error:
        yield _failed(f"{api.base}/spaces/{key}#attachments", error)


def _history(api: web.Api, page_id: str, version: int, current: str) -> io.BytesIO:
    """The lines previous versions had and the current page no longer has, version by version."""
    seen = set(extract.storage_text(current).splitlines())
    parts = []
    for number in range(version - 1, max(version - 1 - MAX_VERSIONS, 0), -1):
        try:
            old = api.get(
                f"/rest/api/content/{page_id}",
                {"status": "historical", "version": number, "expand": "body.storage"},
            )
        except web.WebError:
            continue  # a version that won't come back: the others still do
        body = ((old.get("body") or {}).get("storage") or {}).get("value", "")
        gone = [line for line in extract.storage_text(body).splitlines() if line not in seen]
        seen.update(gone)
        if gone:
            parts.append(f"--- version {number} ---\n" + "\n".join(gone))
    return io.BytesIO("\n".join(parts).encode("utf-8"))


def _download(api: web.Api, address: str) -> io.BytesIO:
    """An attachment, read whole: a zip must be seekable to be opened like a folder."""
    with api.open(address) as response:
        return io.BytesIO(response.read(_MAX_DOWNLOAD + 1))


def _about(item: dict) -> dict[str, str]:
    """Who made `item`, who changed it last and when, whatever Confluence leaves out."""
    history, version = _object(item.get("history")), _object(item.get("version"))
    return known(**{
        CREATED_BY: _who(history.get("createdBy")),
        MODIFIED_BY: _who(version.get("by")),
        MODIFIED_AT: version.get("when"),
    })


def _who(user: object) -> str:
    """A user as "Name <email>": Cloud may hide the e-mail, Data Center gives a username."""
    user = _object(user)
    name = user.get("displayName") or user.get("publicName") or user.get("username")
    return person(name, user.get("email"))


def _object(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _text(path: str, text: str, about: dict[str, str]) -> SourceFile:
    data = text.encode("utf-8")
    return SourceFile(path, len(data), partial(io.BytesIO, data), about)


def _failed(path: str, error: web.WebError) -> SourceFile:
    return SourceFile(path, 0, partial(_fail, error))


def _fail(error: web.WebError) -> NoReturn:
    raise error

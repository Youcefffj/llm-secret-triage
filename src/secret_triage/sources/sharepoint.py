"""SharePoint, OneDrive and Teams files as a source, through Microsoft Graph.

A site address (https://company.sharepoint.com/sites/Finance, a Teams team's
site, or a OneDrive: https://company-my.sharepoint.com/personal/jane_company_com)
and an application registered in the company's Entra ID (Azure AD), allowed to
read sites (Sites.Read.All, or Sites.Selected for chosen sites). The tool logs
in as that application, never as a person. Every file of every document library
of the site is downloaded once, read, and let go. Who created it and who changed
it last go with it, as Graph lists them.
"""

import io
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from functools import partial
from typing import NoReturn

from . import CREATED_BY, MODIFIED_AT, MODIFIED_BY, SourceFile, known, person, web

LOGIN = "https://login.microsoftonline.com"
GRAPH = "https://graph.microsoft.com/v1.0"
_MAX_DOWNLOAD = 50 * 1024 * 1024
_REFRESH = 45 * 60  # a token lives an hour: a long scan gets a new one before


@dataclass(frozen=True)
class Reach:
    ok: bool
    reason: str     # ok, auth, not-sharepoint, tls, unreachable
    detail: str     # ok: the site's name


class _Graph:
    """Microsoft Graph as the registered application: a token, renewed as the scan goes."""

    def __init__(self, tenant: str, client_id: str, secret: str | None):
        if not (tenant.strip() and client_id.strip() and secret):
            raise web.WebError("auth", "a tenant, an application ID and its secret are all needed")
        self.tenant, self.client_id, self.secret = tenant.strip(), client_id.strip(), secret
        self.api = web.Api(GRAPH, "", "", missing="not-sharepoint")
        # None, not 0: the monotonic clock starts at boot, so 0 looks recent on a fresh machine
        self.issued: float | None = None

    def get(self, path: str, params: dict | None = None) -> dict:
        self.renew()
        return self.api.get(path, params)

    def renew(self) -> None:
        """A fresh token, unless the one in hand is still young."""
        if self.issued is not None and time.monotonic() - self.issued < _REFRESH:
            return
        form = urllib.parse.urlencode({
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.secret,
            "scope": "https://graph.microsoft.com/.default",
        }).encode()
        address = f"{LOGIN}/{urllib.parse.quote(self.tenant)}/oauth2/v2.0/token"
        request = urllib.request.Request(address, data=form, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                token = json.load(response)["access_token"]
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")[:300]
            raise web.WebError("auth", f"Entra ID refused the application: {detail}") from error
        except (urllib.error.URLError, OSError, ValueError, KeyError) as error:
            raise web.WebError("unreachable", f"no token from {LOGIN}: {error}") from error
        self.api.auth = f"Bearer {token}"
        self.issued = time.monotonic()

    def paged(self, path: str, params: dict | None = None) -> Iterator[dict]:
        page = self.get(path, params)
        while True:
            yield from page.get("value", [])
            following = page.get("@odata.nextLink")
            if not following:
                return
            page = self.get(following)


def _site_path(location: str) -> str:
    """/sites/{host}:{path}: Graph's way of naming a site by its address."""
    address = urllib.parse.urlparse(location.strip())
    if not address.hostname or not address.hostname.endswith(".sharepoint.com"):
        raise web.WebError("not-sharepoint", f"not a SharePoint address: {location!r}")
    path = address.path.rstrip("/")
    if not path:  # the root site
        return f"/sites/{address.hostname}"
    return f"/sites/{address.hostname}:{urllib.parse.quote(path)}"


def check(location: str, tenant: str, client_id: str, secret: str | None) -> Reach:
    """Log in as the application and find the site, as a scan starts."""
    try:
        graph = _Graph(tenant, client_id, secret)
        site = graph.get(_site_path(location))
        libraries = list(graph.paged(f"/sites/{site['id']}/drives"))
    except web.WebError as error:
        return Reach(False, error.reason, error.detail)
    return Reach(True, "ok", f"{site.get('displayName') or site.get('name')} ({len(libraries)})")


def walk(location: str, tenant: str, client_id: str, secret: str | None) -> Iterator[SourceFile]:
    """Every file of every document library of the site."""
    try:
        graph = _Graph(tenant, client_id, secret)
        site = graph.get(_site_path(location))
        drives = list(graph.paged(f"/sites/{site['id']}/drives"))
    except web.WebError as error:
        yield SourceFile(location, 0, partial(_fail, error))
        return
    for drive in drives:
        yield from _folder(graph, drive["id"], "root", drive.get("webUrl") or location)


def _folder(graph: _Graph, drive: str, item: str, where: str) -> Iterator[SourceFile]:
    try:
        children = list(graph.paged(f"/drives/{drive}/items/{item}/children", {"$top": 200}))
    except web.WebError as error:
        # a folder that won't list: listed as unread, the rest of the library goes on
        yield SourceFile(where, 0, partial(_fail, error))
        return
    for child in sorted(children, key=lambda entry: entry.get("name", "")):
        address = child.get("webUrl") or f"{where}/{child.get('name')}"
        if "folder" in child:
            yield from _folder(graph, drive, child["id"], address)
        elif "file" in child:
            size = int(child.get("size") or 0)
            yield SourceFile(address, size, partial(_download, graph, drive, child), _about(child))


def _about(item: dict) -> dict[str, str]:
    """Who created the file, who changed it last and when, whatever Graph leaves out."""
    return known(**{
        CREATED_BY: _who(item.get("createdBy")),
        MODIFIED_BY: _who(item.get("lastModifiedBy")),
        MODIFIED_AT: item.get("lastModifiedDateTime"),
    })


def _who(identity: object) -> str:
    """Graph's identity set ({"user": {"displayName", "email"}}) as "Name <email>"."""
    user = identity.get("user") if isinstance(identity, dict) else None
    if not isinstance(user, dict):
        return ""
    return person(user.get("displayName"), user.get("email"))


def _download(graph: _Graph, drive: str, item: dict) -> io.BytesIO:
    """The file, read whole: a zip must be seekable to be opened like a folder."""
    link = item.get("@microsoft.graph.downloadUrl")
    try:
        if link:  # a short-lived address that needs no token
            with urllib.request.urlopen(link, timeout=120) as response:
                return io.BytesIO(response.read(_MAX_DOWNLOAD + 1))
        graph.renew()
        with graph.api.open(f"/drives/{drive}/items/{item['id']}/content") as response:
            return io.BytesIO(response.read(_MAX_DOWNLOAD + 1))
    except (urllib.error.URLError, OSError) as error:
        raise OSError(f"download failed: {error}") from error


def _fail(error: Exception) -> NoReturn:
    raise OSError(str(error)) from error

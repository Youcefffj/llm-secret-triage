"""The repositories of a Bitbucket, Cloud or Data Center: what a Bitbucket source clones and reads.

Cloud: https://bitbucket.org/<workspace>, an Atlassian account and an API token.
Data Center: https://bitbucket.company.com, an HTTP access token; the scope, if
given, is a list of project keys.
"""

import urllib.parse
from dataclasses import dataclass

from . import web


@dataclass(frozen=True)
class Repository:
    label: str      # PROJECT/repo, or workspace/repo
    clone_url: str  # over HTTPS: the token goes along as a header


@dataclass(frozen=True)
class Reach:
    ok: bool
    reason: str     # ok, auth, not-bitbucket, tls, unreachable
    detail: str     # ok: how many repositories the account sees


def repositories(
    location: str, username: str, token: str | None, scope: str = ""
) -> list[Repository]:
    address = urllib.parse.urlparse(location.strip())
    if address.hostname == "bitbucket.org":
        workspace = address.path.strip("/").split("/")[0]
        if not workspace:
            raise web.WebError("not-bitbucket", "name the workspace: bitbucket.org/<workspace>")
        return _cloud(workspace, username, token)
    return _data_center(location, username, token, scope)


def check(location: str, username: str, token: str | None, scope: str = "") -> Reach:
    try:
        found = repositories(location, username, token, scope)
    except web.WebError as error:
        return Reach(False, error.reason, error.detail)
    return Reach(True, "ok", str(len(found)))


def _cloud(workspace: str, username: str, token: str | None) -> list[Repository]:
    api = web.Api("https://api.bitbucket.org", username, token, missing="not-bitbucket")
    found = []
    page = api.get(f"/2.0/repositories/{urllib.parse.quote(workspace)}", {"pagelen": 100})
    while True:
        for repo in page.get("values", []):
            href = _https(repo.get("links", {}).get("clone", []), "https")
            if href:
                found.append(Repository(repo.get("full_name", href), _without_user(href)))
        if not page.get("next"):
            return found
        page = api.get(page["next"])


def _data_center(location: str, username: str, token: str | None, scope: str) -> list[Repository]:
    api = web.Api(location, username, token, missing="not-bitbucket")
    projects = [key.strip() for key in scope.split(",") if key.strip()]
    listings = (
        [f"/rest/api/1.0/projects/{urllib.parse.quote(key)}/repos" for key in projects]
        or ["/rest/api/1.0/repos"]
    )
    found = []
    for listing in listings:
        start = 0
        while True:
            page = api.get(listing, {"limit": 100, "start": start})
            for repo in page.get("values", []):
                href = _https(repo.get("links", {}).get("clone", []), "http")
                if href:
                    label = f"{(repo.get('project') or {}).get('key', '?')}/{repo.get('slug', '?')}"
                    found.append(Repository(label, _without_user(href)))
            if page.get("isLastPage", True):
                break
            start = page.get("nextPageStart", start + 100)
    return found


def _https(links: list[dict], name: str) -> str:
    return next((link["href"] for link in links if link.get("name") == name), "")


def _without_user(href: str) -> str:
    """Bitbucket writes the caller's name into clone links: the header carries who it is."""
    parts = urllib.parse.urlsplit(href)
    host = parts.hostname or ""
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urllib.parse.urlunsplit(parts._replace(netloc=netloc))

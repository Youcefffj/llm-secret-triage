"""What a team has set up: the sources it scans, and the model it asks. A JSON file each.

A source is a place to scan, saved once under a name: a folder, a Windows share,
an archive. Its credentials, for the sources that need some, never go in here.
"""

import contextlib
import json
import os
import secrets
import sys
import zipfile
from dataclasses import asdict, dataclass, fields, replace
from datetime import datetime
from pathlib import Path

from . import config, vault
from .sources import bitbucket, confluence, sharepoint, smb
from .sources import git as git_source

FOLDER = "folder"                   # a local folder, or a share already mounted
WINDOWS_SHARE = "windows-share"     # \\server\share, read as it is on Windows
SMB = "smb"                         # \\server\share read over the network with an account
ARCHIVE = "archive"                 # a .zip: an export from OneDrive, SharePoint, Google Drive...
CONFLUENCE = "confluence"           # a Confluence, Cloud or Data Center, through its API
GIT = "git"                         # one Git repository, any host, its whole history
BITBUCKET = "bitbucket"             # every repository of a Bitbucket, Cloud or Data Center
SHAREPOINT = "sharepoint"           # a SharePoint, Teams or OneDrive site, through Microsoft Graph
SOURCE_TYPES = (FOLDER, WINDOWS_SHARE, SMB, ARCHIVE, CONFLUENCE, GIT, BITBUCKET, SHAREPOINT)
# the kinds that log in: their password, token or secret is in the keychain
WITH_SECRET = (SMB, CONFLUENCE, GIT, BITBUCKET, SHAREPOINT)


@dataclass(frozen=True)
class Source:
    id: str
    name: str           # what the team calls it: "Partage compta"
    type: str
    location: str       # a path, \\server\share, a .zip file
    created_at: str
    username: str = ""  # the account it logs in with (SMB, a Confluence Cloud email)
    scope: str = ""     # space keys (Confluence), project keys (Bitbucket); empty, all
    tenant: str = ""    # SharePoint: the Entra ID tenant; `username` is the application's ID


@dataclass(frozen=True)
class Check:
    """Whether a source can be read from this machine, and if not, why."""

    ok: bool
    reason: str         # a key the page translates: ok, missing, not-a-folder...
    detail: str         # ok: what was found, a number the page words. else the path or error


@dataclass(frozen=True)
class Settings:
    """The model asked when a triage starts from the UI. Language and theme are the browser's."""

    provider: str = "local"
    model: str = config.DEFAULT_MODELS["local"] or ""
    base_url: str = config.LOCAL_BASE_URL


def _file(name: str) -> Path:
    return config.data_dir() / name


def _read(name: str, default):
    path = _file(name)
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _write(name: str, data) -> None:
    config.private(config.data_dir())
    path = _file(name)
    # written aside then swapped in: a crash mid-write never leaves half a file
    partial = path.with_name(path.name + ".tmp")
    partial.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    partial.replace(path)


def sources() -> list[Source]:
    return [Source(**entry) for entry in _read("sources.json", [])]


def source(source_id: str) -> Source:
    for entry in sources():
        if entry.id == source_id:
            return entry
    raise KeyError(f"no source {source_id!r}")


def add_source(
    name: str,
    type: str,  # noqa: A002
    location: str,
    *,
    username: str = "",
    password: str | None = None,
    scope: str = "",
    tenant: str = "",
) -> Source:
    """Save a source. Its password, if it has one, goes to the keychain, never to the file."""
    added = Source(
        id=secrets.token_hex(4),
        name=_required(name, "name"),
        type=_type(type),
        location=_required(location, "location"),
        created_at=datetime.now().isoformat(timespec="seconds"),
        username=(username or "").strip(),
        scope=(scope or "").strip(),
        tenant=(tenant or "").strip(),
    )
    if password:
        vault.store(added.id, password)
    _write("sources.json", [asdict(entry) for entry in sources()] + [asdict(added)])
    return added


def update_source(
    source_id: str,
    *,
    name: str,
    type: str,  # noqa: A002
    location: str,
    username: str = "",
    password: str | None = None,
    scope: str = "",
    tenant: str = "",
) -> Source:
    """Change a source. No password given: the one in the keychain stays."""
    updated = replace(
        source(source_id),
        name=_required(name, "name"),
        type=_type(type),
        location=_required(location, "location"),
        username=(username or "").strip(),
        scope=(scope or "").strip(),
        tenant=(tenant or "").strip(),
    )
    if password:
        vault.store(source_id, password)
    _write(
        "sources.json",
        [asdict(updated if entry.id == source_id else entry) for entry in sources()],
    )
    return updated


def remove_source(source_id: str) -> None:
    source(source_id)  # KeyError if there is none
    _write("sources.json", [asdict(entry) for entry in sources() if entry.id != source_id])
    # no keychain: nothing could have been kept in it
    with contextlib.suppress(vault.VaultError):
        vault.forget(source_id)


def password(found: Source) -> str | None:
    """The source's password, from the keychain. None if it has none."""
    return vault.fetch(found.id) if found.type in WITH_SECRET else None


def _required(value: str, what: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError(f"a source needs a {what}")
    return value


def _type(value: str) -> str:
    if value not in SOURCE_TYPES:
        raise ValueError(f"unknown source type {value!r}")
    return value


def check(
    type: str,  # noqa: A002
    location: str,
    username: str = "",
    secret: str | None = None,
    tenant: str = "",
) -> Check:
    """Can this machine read the place? Checked before saving, and before each scan."""
    if type == SMB:
        reach = smb.check(location, username, secret)
        return Check(reach.ok, reach.reason, reach.detail)
    if type == CONFLUENCE:
        reached = confluence.check(location, username, secret)
        return Check(reached.ok, reached.reason, reached.detail)
    if type == GIT:
        answered = git_source.check(location, username, secret)
        return Check(answered.ok, answered.reason, answered.detail)
    if type == BITBUCKET:
        listed = bitbucket.check(location, username, secret)
        return Check(listed.ok, listed.reason, listed.detail)
    if type == SHAREPOINT:
        found = sharepoint.check(location, tenant, username, secret)
        return Check(found.ok, found.reason, found.detail)
    path = Path(location.strip()).expanduser()
    if type == WINDOWS_SHARE and sys.platform != "win32":
        if not path.is_dir():
            return Check(False, "share-not-mounted", location)
    if type == ARCHIVE:
        if not path.is_file():
            return Check(False, "missing", str(path))
        if not zipfile.is_zipfile(path):
            return Check(False, "not-a-zip", str(path))
        return Check(True, "ok", str(max(1, round(path.stat().st_size / (1024 * 1024)))))
    if not path.exists():
        return Check(False, "missing", str(path))
    if not path.is_dir():
        return Check(False, "not-a-folder", str(path))
    try:
        with os.scandir(path) as entries:
            count = sum(1 for _ in zip(range(1000), entries, strict=False))
    except OSError as error:
        return Check(False, "denied", str(error))
    return Check(True, "ok", f"{count}{'+' if count == 1000 else ''}")


def settings() -> Settings:
    stored = _read("settings.json", {})
    known = {field.name for field in fields(Settings)}
    return Settings(**{key: value for key, value in stored.items() if key in known})


def save_settings(**changes) -> Settings:
    known = {field.name for field in fields(Settings)}
    unknown = set(changes) - known
    if unknown:
        raise ValueError(f"unknown settings: {', '.join(sorted(unknown))}")
    if changes.get("provider", "local") not in config.DEFAULT_MODELS:
        raise ValueError(f"unknown provider {changes['provider']!r}")
    updated = replace(settings(), **{key: str(value) for key, value in changes.items()})
    _write("settings.json", asdict(updated))
    return updated

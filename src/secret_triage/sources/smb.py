"""An SMB share as a source: read over the network with an account, nothing mounted.

Written \\\\server\\share\\folder or smb://server/share/folder. Each file is opened on
the share and read once: nothing of it is copied to the disk.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from functools import partial
from typing import NoReturn

import smbclient
from smbprotocol.exceptions import (
    AccessDenied,
    BadNetworkName,
    LogonFailure,
    ObjectNameNotFound,
    SMBAuthenticationError,
    SMBException,
    SMBOSError,
)
from smbprotocol.header import NtStatus

from . import SourceFile


@dataclass(frozen=True)
class Reach:
    """Whether the share answered, and if not, why: a key the page translates."""

    ok: bool
    reason: str     # ok, bad-address, smb-auth, smb-no-share, denied, missing, smb-unreachable
    detail: str


# what the file-level calls say, as an NT status inside an OSError
_STATUS_REASONS = {
    NtStatus.STATUS_ACCESS_DENIED: "denied",
    NtStatus.STATUS_OBJECT_NAME_NOT_FOUND: "missing",
    NtStatus.STATUS_OBJECT_PATH_NOT_FOUND: "missing",
    NtStatus.STATUS_BAD_NETWORK_NAME: "smb-no-share",
    NtStatus.STATUS_LOGON_FAILURE: "smb-auth",
}


def unc(location: str) -> str:
    """\\\\server\\share\\path, from either way of writing it."""
    text = location.strip()
    if text.lower().startswith("smb://"):
        text = text[len("smb://") :]
    parts = [part for part in text.replace("/", "\\").split("\\") if part]
    if len(parts) < 2:
        raise ValueError(f"not a share address: {location!r}, expected \\\\server\\share")
    return "\\\\" + "\\".join(parts)


def connect(location: str, username: str, password: str | None) -> str:
    """Log in to the share's server. Returns the share's address, written the SMB way."""
    path = unc(location)
    smbclient.register_session(
        path.lstrip("\\").split("\\")[0],
        username=username or None,
        password=password or None,
        connection_timeout=15,
    )
    return path


def check(location: str, username: str, password: str | None) -> Reach:
    """Log in and list the top of the share, as a scan would start."""
    try:
        path = connect(location, username, password)
        count = sum(1 for _ in zip(range(1000), smbclient.scandir(path), strict=False))
    except ValueError as error:
        reason = "bad-address" if "share address" in str(error) else "smb-unreachable"
        return Reach(False, reason, str(error))
    except (LogonFailure, SMBAuthenticationError) as error:
        return Reach(False, "smb-auth", str(error))
    except BadNetworkName as error:
        return Reach(False, "smb-no-share", str(error))
    except AccessDenied as error:
        return Reach(False, "denied", str(error))
    except ObjectNameNotFound as error:
        return Reach(False, "missing", str(error))
    except SMBOSError as error:
        return Reach(False, _STATUS_REASONS.get(error.ntstatus, "smb-unreachable"), str(error))
    except (OSError, SMBException) as error:
        return Reach(False, "smb-unreachable", str(error))
    return Reach(True, "ok", f"{count}{'+' if count == 1000 else ''}")


def walk(location: str, username: str, password: str | None) -> Iterator[SourceFile]:
    """Every file under the share's folder, in name order, subfolders included."""
    return _walk(connect(location, username, password))


def _walk(directory: str) -> Iterator[SourceFile]:
    try:
        entries = sorted(smbclient.scandir(directory), key=lambda entry: entry.name)
    except (OSError, SMBException) as error:
        # a folder the account may not list still shows up, as one file that can't be opened
        yield SourceFile(directory, 0, partial(_fail, error))
        return
    for entry in entries:
        path = f"{directory}\\{entry.name}"
        try:
            # a link can point back up the share: never followed
            if entry.is_dir(follow_symlinks=False):
                yield from _walk(path)
                continue
            if not entry.is_file(follow_symlinks=False):
                continue
            size = entry.stat().st_size
        except (OSError, SMBException) as error:
            yield SourceFile(path, 0, partial(_fail, error))
            continue
        yield SourceFile(path, size, partial(_open, path))


def _open(path: str):
    try:
        return smbclient.open_file(path, mode="rb")
    except SMBException as error:  # the scan counts an OSError as "cannot open"
        raise OSError(str(error)) from error


def _fail(error: Exception) -> NoReturn:
    raise OSError(str(error)) from error

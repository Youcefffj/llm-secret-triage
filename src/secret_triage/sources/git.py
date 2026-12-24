"""Git repositories as a source: cloned to a temporary folder, read, then deleted.

betterleaks reads every commit of every branch: a password deleted in a later
commit is still in the history. The documents of the latest commit (Office, PDF,
zip), which a diff can't show, go through the usual extraction.

Over HTTPS the token goes in an HTTP header handed to git through its
environment: never on a command line, never in the clone's config. Over SSH,
git uses the keys and the agent of the account running the tool.
"""

import base64
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from functools import partial
from pathlib import Path, PurePath

from .. import extract
from . import SourceFile

_TIMEOUT = 3600  # a large repository takes a while to clone


class GitError(OSError):
    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Reach:
    ok: bool
    reason: str     # ok, no-git, auth, missing, unreachable, tls, git-error
    detail: str     # ok: how many branches


def _env(username: str, token: str | None) -> dict[str, str]:
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",  # a missing password fails, it never waits for a keyboard
        "GCM_INTERACTIVE": "never",
        "GIT_SSH_COMMAND": os.environ.get("GIT_SSH_COMMAND", "ssh -o BatchMode=yes"),
    }
    if token:
        if username:  # Bitbucket Cloud, GitHub, GitLab: a user and a token
            value = "Basic " + base64.b64encode(f"{username}:{token}".encode()).decode()
        else:  # Bitbucket Data Center: an HTTP access token alone
            value = f"Bearer {token}"
        env.update(
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="http.extraHeader",
            GIT_CONFIG_VALUE_0=f"Authorization: {value}",
        )
    return env


def _git(args: list[str], username: str, token: str | None) -> str:
    binary = shutil.which("git")
    if binary is None:
        raise GitError("no-git", "git is not installed on this machine")
    try:
        result = subprocess.run(
            [binary, *args],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env=_env(username, token),
            stdin=subprocess.DEVNULL,
            timeout=_TIMEOUT,
        )
    except subprocess.TimeoutExpired as error:
        raise GitError("unreachable", f"git took over {_TIMEOUT}s") from error
    if result.returncode != 0:
        raise GitError(_reason(result.stderr), result.stderr.strip()[-400:])
    return result.stdout


def _reason(stderr: str) -> str:
    """What git's own words say went wrong."""
    text = stderr.lower()
    if "ssl certificate" in text or "certificate verify" in text:
        return "tls"
    if any(word in text for word in ("authentication failed", "could not read username",
                                     "permission denied", "403", "401", "access denied")):
        return "auth"
    if any(word in text for word in ("not found", "does not exist", "doesn't exist",
                                     "does not appear to be a git repository")):
        return "missing"
    if any(word in text for word in ("could not resolve", "connection refused", "timed out",
                                     "unable to access", "could not connect")):
        return "unreachable"
    return "git-error"


def check(url: str, username: str, token: str | None) -> Reach:
    """Ask the server for the repository's branches, as a clone would start."""
    try:
        heads = _git(["ls-remote", "--heads", url.strip()], username, token)
    except GitError as error:
        return Reach(False, error.reason, error.detail)
    return Reach(True, "ok", str(len(heads.splitlines())))


def clone(url: str, username: str, token: str | None, into: Path) -> None:
    """Every branch of the repository into `into`, the default one checked out."""
    _git(["clone", "--quiet", url.strip(), str(into)], username, token)


def documents(repo: Path, label: str) -> Iterator[SourceFile]:
    """The files of the checkout that a diff shows nothing of: Office, PDF, archives."""
    for path in sorted(repo.rglob("*")):
        relative = path.relative_to(repo)
        if relative.parts[0] == ".git" or not path.is_file():
            continue
        if PurePath(path.name).suffix.lower() in extract.DOCUMENTS:
            yield SourceFile(
                f"{label}/{relative.as_posix()}", path.stat().st_size, partial(open, path, "rb")
            )


def label(url: str) -> str:
    """owner/repo, from https://host/owner/repo.git, git@host:owner/repo.git or a local path."""
    text = url.strip().replace("\\", "/").rstrip("/").removesuffix(".git")
    if "://" in text:
        parts = text.split("://", 1)[1].split("/")[1:]  # the host goes
    else:
        parts = text.split(":", 1)[-1].split("/")  # git@host: goes, so does a drive letter
    parts = [part for part in parts if part]
    return "/".join(parts[-2:]) if parts else url


def remove(folder: Path) -> None:
    """Delete a clone. git leaves its objects read-only, which Windows refuses to delete."""

    def writable(function, path, _):
        os.chmod(path, stat.S_IWRITE)
        function(path)

    if sys.version_info >= (3, 12):
        shutil.rmtree(folder, onexc=writable)
    else:
        shutil.rmtree(folder, onerror=writable)

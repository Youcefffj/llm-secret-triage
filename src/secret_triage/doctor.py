"""Get a machine ready: check what the tool needs, and fetch betterleaks when it's missing.

betterleaks is fetched from its official GitHub release, and the archive must match
the SHA-256 written below before anything is unpacked. The checksums are pinned
here rather than read from the release page: a release swapped after the fact
would come with matching checksums.
"""

import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from . import config
from .scanners import betterleaks

BETTERLEAKS_VERSION = "1.10.1"

# from betterleaks' checksums.txt for 1.10.1, for the systems the tool runs on
_BETTERLEAKS_SHA256 = {
    ("darwin", "arm64"): "ca91eb3b006f15478411f235b5e2712fb15cea74f6701ebadc2364efe0af1403",
    ("darwin", "x64"): "1ae2e3885d161918d8ad2e911e205e73f0d9ffba52c85b38126586c52d355ef4",
    ("linux", "arm64"): "62a63199f9f61a6b5e5a6f58f048493db20fbc8c770014f4d903a4d97886e1bf",
    ("linux", "x64"): "c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e",
    ("windows", "arm64"): "f93d26dfc7b939f967c74e3f908b44faec1b1cb6ffb29c75c0a1d7e713ab8f70",
    ("windows", "x64"): "53d4b37635a999992fb8e1d79f8215279315cbb3b4139314289b69407e79143d",
}
_RELEASES = "https://github.com/betterleaks/betterleaks/releases/download"


class SetupError(RuntimeError):
    """betterleaks could not be fetched, or what came back is not what was expected."""


@dataclass(frozen=True)
class Check:
    """One thing the tool needs, and whether this machine has it."""

    name: str        # betterleaks, data, model-server, model, claude, codex
    ok: bool
    required: bool   # betterleaks and the data folder are. a model is needed only to triage
    detail: str      # what was found: a version, a path, an error
    fix: str         # what to do about it, when not ok


def checks(base_url: str = config.LOCAL_BASE_URL, model: str | None = None) -> list[Check]:
    """Everything the tool can use on this machine, in the order a user sets it up."""
    model = model or config.DEFAULT_MODELS["local"]
    server, served = _model_server(base_url)
    found = [_betterleaks(), _data(), server]
    found.append(
        Check(
            "model",
            model in served,
            required=False,
            detail=model,
            fix=f"load {model} in your model server, or pick one of the models it serves",
        )
    )
    git = shutil.which("git")
    found.append(
        Check(
            "git",
            git is not None,
            required=False,
            detail=git or "not found",
            fix="install git to scan Git repositories and Bitbucket",
        )
    )
    for cli in ("claude", "codex"):
        path = shutil.which(cli)
        found.append(
            Check(
                cli,
                path is not None,
                required=False,
                detail=path or "not found",
                fix=f"install the {cli} CLI and log in, to triage with that subscription",
            )
        )
    return found


def _betterleaks() -> Check:
    try:
        binary = betterleaks.find_binary()
        version = subprocess.run(
            [binary, "version"], capture_output=True, encoding="utf-8", timeout=30
        ).stdout.strip()
    except (betterleaks.BetterleaksError, OSError, subprocess.SubprocessError) as error:
        return Check("betterleaks", False, True, str(error), "run `secret-triage setup`")
    return Check("betterleaks", True, True, f"{version} ({binary})", "")


def _data() -> Check:
    folder = config.data_dir()
    try:
        config.private(folder)
        probe = folder / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError as error:
        return Check("data", False, True, f"{folder}: {error}", "set SECRET_TRIAGE_DATA_DIR")
    return Check("data", True, True, str(folder), "")


def served_models(base_url: str) -> list[str]:
    """The models a local OpenAI-compatible server offers. Raises OSError when it's not there."""
    try:
        with urllib.request.urlopen(base_url.rstrip("/") + "/models", timeout=3) as response:
            return [entry["id"] for entry in json.load(response).get("data", [])]
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise OSError(f"not an OpenAI-compatible answer: {error}") from error


def _model_server(base_url: str) -> tuple[Check, list[str]]:
    try:
        models = served_models(base_url)
    except OSError as error:  # URLError is one
        failed = Check(
            "model-server",
            False,
            required=False,
            detail=f"{base_url}: {getattr(error, 'reason', error)}",
            fix="start LM Studio's server (`lms server start`) or Ollama, "
            "or use the claude or codex CLI",
        )
        return failed, []
    return Check("model-server", True, False, ", ".join(models), ""), models


def target() -> tuple[str, str]:
    """(system, architecture) as betterleaks names its release archives."""
    system = {"win32": "windows", "darwin": "darwin"}.get(sys.platform, "linux")
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "x64"
    return system, arch


def install_betterleaks() -> Path:
    """Fetch betterleaks into the tool's own folder, checked against its pinned SHA-256."""
    system, arch = target()
    expected = _BETTERLEAKS_SHA256.get((system, arch))
    if expected is None:
        raise SetupError(f"no betterleaks build known for {system}/{arch}: install it by hand")
    extension = "zip" if system == "windows" else "tar.gz"
    name = f"betterleaks_{BETTERLEAKS_VERSION}_{system}_{arch}.{extension}"
    url = f"{_RELEASES}/v{BETTERLEAKS_VERSION}/{name}"
    try:
        with urllib.request.urlopen(url, timeout=120) as response:
            archive = response.read()
    except (urllib.error.URLError, OSError) as error:
        raise SetupError(f"could not download {url}: {error}") from error
    actual = hashlib.sha256(archive).hexdigest()
    if actual != expected:
        raise SetupError(f"{name} does not match its pinned SHA-256 ({actual}): not installed")

    executable = "betterleaks.exe" if system == "windows" else "betterleaks"
    # only the one file is read out of the archive, written under a name chosen here
    if extension == "zip":
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            content = bundle.read(executable)
    else:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            member = bundle.extractfile(executable)
            if member is None:
                raise SetupError(f"{executable} missing from {name}")
            content = member.read()
    destination = config.private(config.tools_dir()) / executable
    partial = destination.with_name(destination.name + ".part")
    partial.write_bytes(content)
    os.chmod(partial, 0o755)
    partial.replace(destination)
    return destination


# where the usual local model servers listen by default
KNOWN_SERVERS = (
    ("LM Studio", "http://localhost:1234/v1"),
    ("Ollama", "http://localhost:11434/v1"),
    ("llama.cpp", "http://localhost:8080/v1"),
)


@dataclass(frozen=True)
class LocalServer:
    name: str
    base_url: str
    models: list[str]
    error: str          # empty when it answered


def local_servers(also: str | None = None) -> list[LocalServer]:
    """The usual local servers, and `also` if it's another address: which answer, with what."""
    candidates = list(KNOWN_SERVERS)
    if also and also.rstrip("/") not in (url for _, url in KNOWN_SERVERS):
        candidates.append(("custom", also.rstrip("/")))

    def probe(candidate: tuple[str, str]) -> LocalServer:
        name, base_url = candidate
        try:
            return LocalServer(name, base_url, served_models(base_url), "")
        except OSError as error:
            return LocalServer(name, base_url, [], str(getattr(error, "reason", error)))

    # all at once: on Windows a refused connection takes seconds, one after the other they add up
    with ThreadPoolExecutor(len(candidates)) as pool:
        return list(pool.map(probe, candidates))

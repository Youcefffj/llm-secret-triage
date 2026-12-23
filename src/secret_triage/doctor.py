"""Get a machine ready: check what the tool needs, and fetch gitleaks when it's missing.

gitleaks is fetched from its official GitHub release, and the archive must match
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
from .scanners import gitleaks

GITLEAKS_VERSION = "8.30.1"

# from gitleaks_8.30.1_checksums.txt, for the systems the tool runs on
_GITLEAKS_SHA256 = {
    ("darwin", "arm64"): "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    ("darwin", "x64"): "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    ("linux", "arm64"): "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    ("linux", "x64"): "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    ("windows", "arm64"): "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
    ("windows", "x64"): "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
}
_RELEASES = "https://github.com/gitleaks/gitleaks/releases/download"


class SetupError(RuntimeError):
    """gitleaks could not be fetched, or what came back is not what was expected."""


@dataclass(frozen=True)
class Check:
    """One thing the tool needs, and whether this machine has it."""

    name: str        # gitleaks, data, model-server, model, claude, codex
    ok: bool
    required: bool   # gitleaks and the data folder are. a model is needed only to triage
    detail: str      # what was found: a version, a path, an error
    fix: str         # what to do about it, when not ok


def checks(base_url: str = config.LOCAL_BASE_URL, model: str | None = None) -> list[Check]:
    """Everything the tool can use on this machine, in the order a user sets it up."""
    model = model or config.DEFAULT_MODELS["local"]
    server, served = _model_server(base_url)
    found = [_gitleaks(), _data(), server]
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


def _gitleaks() -> Check:
    try:
        binary = gitleaks.find_binary()
        version = subprocess.run(
            [binary, "version"], capture_output=True, encoding="utf-8", timeout=30
        ).stdout.strip()
    except (gitleaks.GitleaksError, OSError, subprocess.SubprocessError) as error:
        return Check("gitleaks", False, True, str(error), "run `secret-triage setup`")
    return Check("gitleaks", True, True, f"{version} ({binary})", "")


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
    """(system, architecture) as gitleaks names its release archives."""
    system = {"win32": "windows", "darwin": "darwin"}.get(sys.platform, "linux")
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "x64"
    return system, arch


def install_gitleaks() -> Path:
    """Fetch gitleaks into the tool's own folder, checked against its pinned SHA-256."""
    system, arch = target()
    expected = _GITLEAKS_SHA256.get((system, arch))
    if expected is None:
        raise SetupError(f"no gitleaks build known for {system}/{arch}: install it by hand")
    extension = "zip" if system == "windows" else "tar.gz"
    name = f"gitleaks_{GITLEAKS_VERSION}_{system}_{arch}.{extension}"
    url = f"{_RELEASES}/v{GITLEAKS_VERSION}/{name}"
    try:
        with urllib.request.urlopen(url, timeout=120) as response:
            archive = response.read()
    except (urllib.error.URLError, OSError) as error:
        raise SetupError(f"could not download {url}: {error}") from error
    actual = hashlib.sha256(archive).hexdigest()
    if actual != expected:
        raise SetupError(f"{name} does not match its pinned SHA-256 ({actual}): not installed")

    executable = "gitleaks.exe" if system == "windows" else "gitleaks"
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

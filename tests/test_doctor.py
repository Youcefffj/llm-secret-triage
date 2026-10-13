import hashlib
import io
import sys
import tarfile
import zipfile

import pytest

from secret_triage import doctor
from secret_triage.scanners import gitleaks


def by_name(checks):
    return {check.name: check for check in checks}


def test_a_machine_without_gitleaks_is_not_ready(monkeypatch):
    def missing():
        raise gitleaks.GitleaksError("gitleaks not found")

    monkeypatch.setattr(gitleaks, "find_binary", missing)
    found = by_name(doctor.checks("http://127.0.0.1:9/v1"))

    assert (found["gitleaks"].ok, found["gitleaks"].required) == (False, True)
    assert "setup" in found["gitleaks"].fix
    assert found["data"].ok
    # no model server: a warning, not a blocker
    assert (found["model-server"].ok, found["model-server"].required) == (False, False)
    assert not found["model"].ok


def test_the_model_server_and_its_models_are_listed(openai_server):
    base_url, _, _ = openai_server
    found = by_name(doctor.checks(base_url))
    assert found["model-server"].ok
    assert found["model-server"].detail == "google/gemma-4-12b-qat"
    assert found["model"].ok


@pytest.mark.parametrize(
    "platform, machine, expected",
    [
        ("darwin", "arm64", ("darwin", "arm64")),
        ("linux", "x86_64", ("linux", "x64")),
        ("linux", "aarch64", ("linux", "arm64")),
        ("win32", "AMD64", ("windows", "x64")),
    ],
)
def test_the_release_is_picked_for_this_system(monkeypatch, platform, machine, expected):
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(doctor.platform, "machine", lambda: machine)
    assert doctor.target() == expected


def tar_gz(name: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        bundle.addfile(info, io.BytesIO(content))
        readme = tarfile.TarInfo("README.md")
        bundle.addfile(readme, io.BytesIO(b""))
    return buffer.getvalue()


def zip_of(name: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr(name, content)
    return buffer.getvalue()


@pytest.fixture
def release(monkeypatch):
    """GitHub replaced by an archive made here, its checksum pinned in place of the real one."""
    served = {}

    def serve(system, arch, archive):
        served["url"] = None
        served["archive"] = archive
        monkeypatch.setattr(doctor, "target", lambda: (system, arch))
        monkeypatch.setitem(
            doctor._GITLEAKS_SHA256, (system, arch), hashlib.sha256(archive).hexdigest()
        )

    def urlopen(url, timeout):
        served["url"] = url
        return io.BytesIO(served["archive"])

    monkeypatch.setattr(doctor.urllib.request, "urlopen", urlopen)
    return serve, served


def test_gitleaks_is_installed_from_its_checked_archive(release, data_folder):
    serve, served = release
    serve("linux", "x64", tar_gz("gitleaks", b"#!/bin/sh\necho 8.30.1\n"))

    installed = doctor.install_gitleaks()

    assert served["url"].endswith("/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz")
    assert installed == data_folder / "bin" / "gitleaks"
    assert installed.read_bytes() == b"#!/bin/sh\necho 8.30.1\n"
    if sys.platform != "win32":
        assert installed.stat().st_mode & 0o111  # executable


def test_on_windows_the_exe_comes_out_of_the_zip(release, data_folder):
    serve, served = release
    serve("windows", "x64", zip_of("gitleaks.exe", b"MZ fake"))

    installed = doctor.install_gitleaks()

    assert served["url"].endswith("gitleaks_8.30.1_windows_x64.zip")
    assert installed == data_folder / "bin" / "gitleaks.exe"


def test_an_archive_that_does_not_match_its_checksum_is_refused(release, data_folder, monkeypatch):
    serve, _ = release
    serve("linux", "x64", tar_gz("gitleaks", b"genuine"))
    monkeypatch.setitem(doctor._GITLEAKS_SHA256, ("linux", "x64"), "0" * 64)

    with pytest.raises(doctor.SetupError, match="does not match"):
        doctor.install_gitleaks()
    assert not (data_folder / "bin" / "gitleaks").exists()


def test_a_system_without_a_known_build_says_so(monkeypatch):
    monkeypatch.setattr(doctor, "target", lambda: ("freebsd", "x64"))
    with pytest.raises(doctor.SetupError, match="by hand"):
        doctor.install_gitleaks()


def test_the_fetched_gitleaks_comes_before_the_one_on_the_path(data_folder):
    name = "gitleaks.exe" if sys.platform == "win32" else "gitleaks"
    (data_folder / "bin").mkdir(parents=True)
    (data_folder / "bin" / name).write_bytes(b"x")
    assert gitleaks.find_binary() == str(data_folder / "bin" / name)

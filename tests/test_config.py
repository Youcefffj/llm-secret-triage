import os
import sys
from pathlib import Path

import pytest

from secret_triage import config


def test_the_environment_variable_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_TRIAGE_DATA_DIR", str(tmp_path / "elsewhere"))
    assert config.data_dir() == tmp_path / "elsewhere"
    assert config.scans_dir() == tmp_path / "elsewhere" / "scans"
    assert config.tools_dir() == tmp_path / "elsewhere" / "bin"


# the data folder follows each system's habit, and never the current folder
@pytest.mark.parametrize(
    "platform, env, expected",
    [
        ("win32", {"LOCALAPPDATA": "C:/Users/a/Local"}, "C:/Users/a/Local/secret-triage"),
        ("darwin", {}, "~/Library/Application Support/secret-triage"),
        ("linux", {"XDG_DATA_HOME": "/srv/data"}, "/srv/data/secret-triage"),
        ("linux", {}, "~/.local/share/secret-triage"),
    ],
)
def test_each_system_has_its_place(monkeypatch, platform, env, expected):
    monkeypatch.delenv("SECRET_TRIAGE_DATA_DIR")
    for name in ("LOCALAPPDATA", "XDG_DATA_HOME"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys, "platform", platform)
    assert config.data_dir() == Path(expected).expanduser()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows keeps AppData per user already")
def test_the_data_folder_is_its_owners_only(data_folder):
    scans = config.private(config.scans_dir())
    assert scans.is_dir()
    assert os.stat(data_folder).st_mode & 0o777 == 0o700
    assert os.stat(scans).st_mode & 0o777 == 0o700

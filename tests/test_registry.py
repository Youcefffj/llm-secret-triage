import os
import sys
import zipfile

import pytest

from secret_triage import registry


def test_sources_are_saved_listed_changed_and_removed(data_folder):
    added = registry.add_source("Partage compta", "folder", "/mnt/compta")
    assert registry.sources() == [added]
    assert (data_folder / "sources.json").is_file()

    changed = registry.update_source(added.id, name="Compta", type="folder", location="/mnt/c")
    assert registry.source(added.id) == changed
    assert (changed.name, changed.location) == ("Compta", "/mnt/c")
    assert changed.created_at == added.created_at

    registry.remove_source(added.id)
    assert registry.sources() == []
    with pytest.raises(KeyError):
        registry.source(added.id)


@pytest.mark.parametrize(
    "name, kind, location, problem",
    [
        ("", "folder", "/mnt", "name"),
        ("x", "folder", "  ", "location"),
        ("x", "ftp", "/mnt", "unknown source type"),
    ],
)
def test_a_source_must_be_complete(name, kind, location, problem):
    with pytest.raises(ValueError, match=problem):
        registry.add_source(name, kind, location)


def test_a_folder_is_checked_before_it_is_scanned(tmp_path):
    (tmp_path / "share").mkdir()
    (tmp_path / "share" / "a.txt").write_text("x")
    (tmp_path / "file.txt").write_text("x")

    assert registry.check("folder", str(tmp_path / "share")).ok
    assert registry.check("folder", str(tmp_path / "nowhere")).reason == "missing"
    assert registry.check("folder", str(tmp_path / "file.txt")).reason == "not-a-folder"


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="permission bits, as a normal user"
)
def test_a_folder_the_account_may_not_read_says_so(tmp_path):
    locked = tmp_path / "rh"
    locked.mkdir()
    locked.chmod(0)
    try:
        assert registry.check("folder", str(locked)).reason == "denied"
    finally:
        locked.chmod(0o700)


def test_an_archive_must_be_a_zip(tmp_path):
    export = tmp_path / "OneDrive.zip"
    with zipfile.ZipFile(export, "w") as archive:
        archive.writestr("notes.txt", "x")
    (tmp_path / "fake.zip").write_text("not a zip")

    assert registry.check("archive", str(export)).ok
    assert registry.check("archive", str(tmp_path / "fake.zip")).reason == "not-a-zip"
    assert registry.check("archive", str(tmp_path / "gone.zip")).reason == "missing"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows reads \\\\server\\share as it is")
def test_a_windows_share_elsewhere_must_be_mounted_first():
    assert registry.check("windows-share", r"\\server\share").reason == "share-not-mounted"


def test_settings_have_defaults_and_keep_what_is_saved():
    assert registry.settings().provider == "local"
    saved = registry.save_settings(provider="claude-code", model="haiku")
    assert (saved.provider, saved.model) == ("claude-code", "haiku")
    assert registry.settings() == saved


def test_unknown_settings_are_refused():
    with pytest.raises(ValueError, match="unknown settings"):
        registry.save_settings(colour="red")
    with pytest.raises(ValueError, match="unknown provider"):
        registry.save_settings(provider="gemini")


def test_until_a_model_is_chosen_the_application_is_not_set_up():
    assert registry.configured() is False
    registry.save_settings(provider="local")
    assert registry.configured() is True


def test_what_the_model_is_shown_defaults_by_where_it_runs_and_can_be_chosen():
    assert registry.exposure(registry.save_settings(provider="local")) == "clear"
    assert registry.exposure(registry.save_settings(provider="anthropic", exposure="")) == "all"
    chosen = registry.save_settings(provider="anthropic", exposure="clear")
    assert registry.exposure(chosen) == "clear"
    with pytest.raises(ValueError, match="unknown exposure"):
        registry.save_settings(exposure="some")


def test_an_api_key_is_kept_in_the_keychain_per_api_never_in_the_settings(data_folder, keychain):
    mistral, openai = "https://api.mistral.ai/v1", "https://api.openai.com/v1"
    registry.save_api_key("openai-compatible", mistral + "/", "sk-mistral")
    registry.save_api_key("openai-compatible", openai, "sk-openai")
    chosen = registry.save_settings(provider="openai-compatible", base_url=mistral, model="m")

    assert registry.api_key("openai-compatible", mistral) == "sk-mistral"
    assert registry.api_key("openai-compatible", openai) == "sk-openai"
    assert "sk-" not in (data_folder / "settings.json").read_text()
    assert registry.model(chosen).hosted is True


def test_with_no_model_chosen_nothing_can_be_asked():
    chosen = registry.save_settings(provider="none")
    with pytest.raises(ValueError, match="no model"):
        registry.model(chosen)
    assert registry.exposure(chosen) == ""

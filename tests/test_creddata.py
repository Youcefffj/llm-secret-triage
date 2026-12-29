import json

import pytest

from secret_triage import answers, config, creddata
from secret_triage.answers import UNDECIDED, Answer
from secret_triage.models import LABEL_NOT_SECRET, LABEL_SECRET

HEADER = ("Id,FileID,Domain,RepoName,FilePath,LineStart,LineEnd,GroundTruth,ValueStart,ValueEnd,"
          "CryptographyKey,PredefinedPattern,Category\n")


def checkout(folder):
    """A CredData checkout as its script leaves it: meta/ and data/, values made up."""
    (folder / "meta").mkdir(parents=True)
    (folder / "data" / "0a1b2c3d" / "src").mkdir(parents=True)
    (folder / "data" / "0a1b2c3d" / "src" / "f1.py").write_bytes(
        b'import os\r\nDB = os.getenv("PASSWORD")\r\npassword = "Xk9mQ2vL"\r\n'
    )
    (folder / "data" / "0a1b2c3d" / "src" / "f2.md").write_bytes(b"token: ghp_made_up\n")
    (folder / "meta" / "0a1b2c3d.csv").write_text(
        HEADER
        + "1,f1,GitHub,0a1b2c3d,data/0a1b2c3d/src/f1.py,2,2,F,,,,,Password\n"
        + "2,f1,GitHub,0a1b2c3d,data/0a1b2c3d/src/f1.py,3,3,T,12,20,,,Password\n"
        + "3,f2,GitHub,0a1b2c3d,data/0a1b2c3d/src/f2.md,1,1,X,7,19,,,Token\n"
    )
    return folder


def test_the_markup_becomes_an_answer_key_with_the_values_read_from_the_files(tmp_path):
    key = creddata.answers(checkout(tmp_path / "CredData"))
    assert key == [
        Answer("0a1b2c3d/src/f1.py", LABEL_NOT_SECRET, "password", "", 2, 2),
        Answer("0a1b2c3d/src/f1.py", LABEL_SECRET, "password", "Xk9mQ2vL", 3, 3),
        Answer("0a1b2c3d/src/f2.md", UNDECIDED, "key, token, secret", "ghp_made_up", 1, 1),
    ]


def test_its_categories_fall_in_a_few_families():
    assert [creddata.family(category) for category in (
        "Key:Password:CMD Password", "PEM Private Key", "Token:UUID", "Auth:Nonce",
        "Auth:Basic Authorization", "Slack Token:Token",
    )] == ["password", "private key", "uuid", "nonce, salt", "in a URL or a header",
           "key, token, secret"]


def test_a_sample_copies_some_files_with_their_answers(tmp_path):
    folder = checkout(tmp_path / "CredData")
    sampled = creddata.sample(folder, tmp_path / "share", files=1, seed=2)
    copied = [p for p in (tmp_path / "share" / "files").rglob("*") if p.is_file()]
    assert len(copied) == sampled.files == 1
    key = answers.read_answers(tmp_path / "share" / "answers.jsonl")
    inside = copied[0].relative_to(tmp_path / "share" / "files")
    assert {answer.path for answer in key} == {inside.as_posix()}
    manifest = json.loads((tmp_path / "share" / "manifest.json").read_text())
    assert (manifest["commit"], manifest["files"], manifest["of"]) == (creddata.COMMIT, 1, 2)
    again = creddata.sample(folder, tmp_path / "again", files=1, seed=2)
    assert again == creddata.Sampled(tmp_path / "again", 1, sampled.secrets, sampled.not_secrets,
                                     sampled.undecided)


def test_credata_is_built_once_by_its_own_script_at_the_pinned_commit(data_folder, monkeypatch):
    monkeypatch.setattr(creddata.shutil, "which", lambda name: f"/bin/{name}")
    commands = []

    def run(command, cwd, check):
        commands.append(command)
        if command[0] == "/bin/git" and "checkout" in command:
            (cwd / "download_data.py").write_text("")
        if command[0] == "/bin/uv":
            (cwd / "tmp").mkdir()  # what the script fetched: removed after

    folder = creddata.fetch(jobs=2, run=run)
    assert folder == config.corpus_cache() / "CredData"
    assert ["/bin/git", "fetch", "--quiet", "--depth", "1", "origin", creddata.COMMIT] in commands
    assert commands[-1] == [
        "/bin/uv", "run", "--no-project", "--with", "pybase62==1.0.0", "python",
        "download_data.py", "--data_dir", "data", "--jobs", "2", "--clean_data",
    ]
    assert not (folder / "tmp").exists()
    commands.clear()
    assert creddata.fetch(run=run) == folder and commands == []  # built already


def test_without_git_or_uv_it_says_so(data_folder, monkeypatch):
    monkeypatch.setattr(creddata.shutil, "which", lambda name: None)
    with pytest.raises(ValueError, match="git and uv"):
        creddata.fetch()

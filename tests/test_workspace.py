import json

from secret_triage import triage, workspace
from secret_triage.models import Candidate, read_jsonl, read_run, write_jsonl


def share_with(tmp_path, **files):
    share = tmp_path / "share"
    share.mkdir()
    for name, content in files.items():
        (share / name).write_bytes(content)
    return share


def test_a_scan_lands_in_the_data_folder_with_what_it_was(tmp_path, fake_betterleaks, data_folder):
    files = {"acces.txt": b"password: Welcome1!", "logo.png": b"\x89PNG\x00"}
    share = share_with(tmp_path, **files)

    out, scan = workspace.scan(share)

    assert out.parent == data_folder / "scans"
    assert out.name.startswith("share-")
    assert [c.path for c in read_jsonl(out)] == [str(share / "acces.txt")]
    about = json.loads(out.with_suffix(".json").read_text())
    assert (about["location"], about["files_read"], about["unread"]) == (str(share.resolve()), 1, 1)
    assert (about["source_id"], about["type"]) == ("", "folder")
    assert [u.reason for u in workspace.unread(out)] == ["binary"]
    assert "binary\t" in workspace.unread_list(out).read_text()


def test_scans_are_listed_latest_first(data_folder):
    folder = data_folder / "scans"
    folder.mkdir(parents=True)
    for name in ("share-20261001-090000", "share-20261013-090000"):
        write_jsonl(folder / f"{name}.jsonl", [])
    assert [info.path.stem for info in workspace.scans()] == [
        "share-20261013-090000",
        "share-20261001-090000",
    ]


def test_a_file_without_its_description_still_lists(data_folder):
    folder = data_folder / "scans"
    folder.mkdir(parents=True)
    path = folder / "old.jsonl"
    write_jsonl(path, [candidate(1)])
    info = workspace.info(path)
    assert (info.location, info.files_read, info.findings) == ("", None, 1)


def candidate(number: int, match: str = "Welcome1!") -> Candidate:
    return Candidate(f"{number:016d}", "betterleaks", "filesystem", f"share/{number}.txt", 1,
                     "password-assignment", match, f"password = {match}")


def fake_provider(answers):
    def ask(system, user):
        return triage.Reply(json.dumps(answers.pop(0)))

    return triage.Provider("local", "fake-model", hosted=False, ask=ask)


def test_a_triage_skips_the_drops_and_saves_each_answer(tmp_path, data_folder):
    source = tmp_path / "scan.jsonl"
    write_jsonl(source, [candidate(1), candidate(2, "CHANGEME"), candidate(3, "Soleil2024")])
    answer = {"verdict": "secret", "confidence": 0.9, "reason": "a password"}
    provider = fake_provider([answer, answer])

    started = workspace.start_triage(source, provider, exposure="clear")
    assert [c.id for c in started.to_send] == ["0000000000000001", "0000000000000003"]
    assert started.run.parent == data_folder / "runs"
    workspace.run_triage(started, provider)

    run, verdicts = read_run(started.run)
    assert run.source == str(source.resolve())
    assert len(verdicts) == 2


def test_the_latest_run_is_the_newest_on_that_very_file(tmp_path, data_folder):
    source, other = tmp_path / "scan.jsonl", tmp_path / "other" / "scan.jsonl"
    other.parent.mkdir()
    for path in (source, other):
        write_jsonl(path, [candidate(1)])
    answer = {"verdict": "not_secret", "confidence": 1, "reason": "a test"}

    first = workspace.start_triage(source, fake_provider([answer]), exposure="clear")
    workspace.run_triage(first, fake_provider([answer]))
    # same name, another file: never mistaken for a run on `source`
    elsewhere = workspace.start_triage(other, fake_provider([answer]), exposure="clear")
    workspace.run_triage(elsewhere, fake_provider([answer]))

    run, verdicts = workspace.latest_run(source)
    assert run.source == str(source.resolve())
    assert workspace.latest_run(tmp_path / "never.jsonl") is None


def test_two_scans_in_the_same_second_keep_both(tmp_path, fake_betterleaks, monkeypatch):
    share = share_with(tmp_path, **{"acces.txt": b"password: Welcome1!"})
    first, _ = workspace.scan(share)
    second, _ = workspace.scan(share)
    assert first != second
    assert first.is_file() and second.is_file()


def test_within_one_second_the_later_one_counts_as_newer(data_folder):
    folder = data_folder / "scans"
    folder.mkdir(parents=True)
    for name in ("share-20261013-090000", "share-20261013-090000-2", "share-20261012-090000"):
        write_jsonl(folder / f"{name}.jsonl", [])
    assert [info.path.stem for info in workspace.scans()] == [
        "share-20261013-090000-2",
        "share-20261013-090000",
        "share-20261012-090000",
    ]

import json

import pytest

from secret_triage import findings, registry, triage, workspace
from secret_triage.models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate, read_jsonl


def share_with(tmp_path, name="share", **files):
    share = tmp_path / name
    share.mkdir(exist_ok=True)
    for file, content in files.items():
        (share / file).write_text(content)
    return share


def by_path(found):
    return {f.candidate.path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]: f for f in found}


def test_a_finding_keeps_its_fingerprint_when_its_line_moves():
    def at(line):
        return Candidate(
            "x", "betterleaks", "filesystem", "share/a.txt", line, "r", "Welcome1!", ""
        )

    assert findings.fingerprint(at(3)) == findings.fingerprint(at(40))


def test_only_the_latest_scan_of_each_place_counts(tmp_path, fake_betterleaks):
    share = share_with(tmp_path, **{"a.txt": "password: Welcome1!"})
    other = share_with(tmp_path, "other", **{"b.txt": "password: Welcome1!"})
    workspace.scan(share)
    (share / "c.txt").write_text("password: Welcome1!")
    workspace.scan(share)
    workspace.scan(other)

    found = findings.current()
    assert sorted(by_path(found)) == ["a.txt", "b.txt", "c.txt"]
    assert {f.status for f in found} == {"new"}
    assert len(findings.latest_scans()) == 2


def test_a_status_is_saved_follows_into_the_label_and_survives_a_new_scan(
    tmp_path, fake_betterleaks
):
    share = share_with(tmp_path, **{"a.txt": "password: Welcome1!", "b.txt": "password: Welcome1!"})
    first, _ = workspace.scan(share)
    marks = {name: f.fingerprint for name, f in by_path(findings.current()).items()}

    assert findings.set_status([marks["a.txt"]], "confirmed", note="ticket INC-42") == 1
    findings.set_status([marks["b.txt"]], "false_positive")
    labels = {c.path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]: c.label for c in read_jsonl(first)}
    assert labels == {"a.txt": LABEL_SECRET, "b.txt": LABEL_NOT_SECRET}

    workspace.scan(share)  # the same place again: decisions stay
    again = by_path(findings.current())
    assert (again["a.txt"].status, again["a.txt"].note) == ("confirmed", "ticket INC-42")
    assert again["b.txt"].status == "false_positive"


def test_unknown_statuses_and_findings_are_refused(tmp_path, fake_betterleaks):
    workspace.scan(share_with(tmp_path, **{"a.txt": "password: Welcome1!"}))
    (finding,) = findings.current()
    with pytest.raises(ValueError, match="not a status"):
        findings.set_status([finding.fingerprint], "maybe")
    with pytest.raises(KeyError):
        findings.set_status(["0000000000000000"], "confirmed")


def test_a_note_alone_leaves_the_status(tmp_path, fake_betterleaks):
    workspace.scan(share_with(tmp_path, **{"a.txt": "password: Welcome1!"}))
    (finding,) = findings.current()
    findings.set_note(finding.fingerprint, "owner: accounting")
    (again,) = findings.current()
    assert (again.status, again.note) == ("new", "owner: accounting")


def test_the_overview_counts_what_the_dashboard_draws(tmp_path, fake_betterleaks, monkeypatch):
    share = share_with(
        tmp_path,
        **{"a.txt": "password: Welcome1!", "b.txt": "password: Welcome1!", "c.txt": "x"},
    )
    (share / "logo.png").write_bytes(b"\x89PNG\x00")
    source = registry.add_source("Compta", "folder", str(share))
    path, _ = workspace.scan(share, source=source)
    found = by_path(findings.current())
    findings.set_status([found["a.txt"].fingerprint], "confirmed")

    # a model has seen b.txt and calls it a secret
    def ask(system, user):
        return triage.Reply(json.dumps({"verdict": "secret", "confidence": 1, "reason": "r"}))

    model = triage.Provider("local", "m", hosted=False, ask=ask)
    workspace.run_triage(workspace.start_triage(path, model, exposure="clear"), model)

    summary = findings.overview(findings.current())
    assert summary.by_status["confirmed"] == 1
    assert summary.by_status["new"] == 1
    assert summary.by_type == [("password-assignment", 2)]
    assert summary.by_source == [("Compta", 2, 2)]
    assert summary.by_verdict == {"secret": 2, "not_secret": 0, "failed": 0, "untriaged": 0}
    assert summary.unread == {"binary": 1}
    assert (summary.places, summary.scans, summary.files_read) == (1, 1, 3)
    assert summary.trend[0]["place"] == "Compta"


def test_settled_findings_need_no_model_and_one_answer_holds_for_a_value_everywhere(
    tmp_path, monkeypatch
):
    from secret_triage.scanners import betterleaks

    def scan(documents):
        rules = {"a.txt": "password-assignment", "b.txt": "password-shaped",
                 "c.txt": "password-shaped", "d.txt": "password-shaped"}
        return [
            Candidate(path[-5], "betterleaks", "filesystem", path, 1,
                      rules[path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]], text, text)
            for path, text in documents
        ]

    monkeypatch.setattr(betterleaks, "find_binary", lambda: "betterleaks")
    monkeypatch.setattr(betterleaks, "scan", scan)
    registry.save_house_formats([{"name": "Matricules", "pattern": r"F\d{5}x", "action": "ignore"}])
    share = share_with(tmp_path, **{
        "a.txt": "Welcome1!", "b.txt": "Soleil2024", "c.txt": "Soleil2024", "d.txt": "F63371x",
    })
    path, _ = workspace.scan(share)
    asked = []

    def ask(system, user):
        asked.append(user)
        return triage.Reply(json.dumps({"verdict": "secret", "confidence": 1, "reason": "r"}))

    model = triage.Provider("local", "m", hosted=False, ask=ask)
    workspace.run_triage(workspace.start_triage(path, model, exposure="clear"), model)
    assert len(asked) == 1  # Soleil2024, once

    found = by_path(findings.current())
    assert found["a.txt"].settled.by == "label" and found["a.txt"].verdict is None
    assert found["b.txt"].verdict.verdict == found["c.txt"].verdict.verdict == "secret"
    assert (found["d.txt"].kept, found["d.txt"].dropped_by) == (False, "house")
    summary = findings.overview(findings.current())
    assert summary.by_verdict == {"secret": 3, "not_secret": 0, "failed": 0, "untriaged": 0}
    assert summary.settled == {"label": 1}

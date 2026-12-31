import json

from secret_triage import answers, triage, workspace
from secret_triage.answers import UNDECIDED, Answer
from secret_triage.cli import main
from secret_triage.models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate, Verdict

ROOT = "/corpus/files"


def found(id_, path, match, line=1, rule="password-shaped", detector="betterleaks"):
    return Candidate(id_, detector, "filesystem", f"{ROOT}/{path}", line, rule, match, match)


def said(id_, verdict):
    return Verdict(id_, verdict, 0.9, "", None, True, 400, 40, None, 1.0, 1.0)


def test_the_key_is_written_and_read_back(tmp_path):
    key = [Answer("a/b.txt", LABEL_SECRET, "label", "Welcome1!"),
           Answer("c.py", UNDECIDED, "Token", "", 3, 4)]
    assert answers.write_answers(tmp_path / "answers.jsonl", key) == 2
    assert answers.read_answers(tmp_path / "answers.jsonl") == key


def test_a_finding_is_matched_by_its_file_then_its_value_or_its_line():
    key = [
        Answer("a.txt", LABEL_SECRET, "label", "Soleil2024!"),
        Answer("b.py", LABEL_NOT_SECRET, "Password", "", 3, 3),
        Answer("b.py", LABEL_SECRET, "Password", "s3cr3t-Value", 7, 7),
    ]
    matched = answers.match([
        found("1", "a.txt", "Soleil2024"),        # a part of the value: whoever reads it sees it
        found("2", "other.txt", "Soleil2024!"),   # another file
        found("3", "b.py", "getenv1234", line=3),  # the key says the line, not the value
        found("4", "b.py", "s3cr3t-Value", line=7),
        found("5", "b.py", "unrelated99", line=7),  # right line, not the value the key gives
    ], key, ROOT)
    assert matched == {"1": key[0], "2": None, "3": key[1], "4": key[2], "5": None}


def test_the_score_counts_the_scanners_misses_and_each_layer():
    key = [
        Answer("a.txt", LABEL_SECRET, "label", "Welcome1!"),
        Answer("b.txt", LABEL_SECRET, "login", "Soleil2024"),
        Answer("c.txt", LABEL_SECRET, "wifi", "Liberty$"),        # the scanner never saw it
        Answer("d.txt", LABEL_NOT_SECRET, "decoy-serial", "CN4XK2210B"),
        Answer("e.txt", UNDECIDED, "Other", "Maybe2020x"),
    ]
    candidates = [
        found("1", "a.txt", "Welcome1!", rule="password-assignment"),  # settled: its label
        found("2", "b.txt", "Soleil2024"),
        found("3", "d.txt", "CN4XK2210B"),
        found("4", "f.txt", "Rapport2019"),   # in no answer: not a secret
        found("5", "e.txt", "Maybe2020x"),    # undecided: left out
    ]
    alone = answers.score(candidates, key, ROOT)
    assert (alone.secrets, alone.found, alone.candidates, alone.true_candidates) == (3, 2, 4, 2)
    assert (alone.flagged, alone.flagged_right) == (4, 2)

    verdicts = [said("2", LABEL_SECRET), said("3", LABEL_NOT_SECRET), said("4", LABEL_SECRET)]
    result = answers.score(candidates, key, ROOT, verdicts)
    assert (result.caught, result.flagged, result.flagged_right) == (2, 3, 2)
    assert round(result.recall, 3) == 0.667 and round(result.precision, 3) == 0.667
    assert result.tiers == {"label": (1, 1), "model": (2, 1)}
    by_kind = {kind.kind: (kind.answers, kind.found, kind.flagged) for kind in result.kinds}
    assert by_kind == {"label": (1, 1, 1), "login": (1, 1, 1), "wifi": (1, 0, 0),
                       "decoy-serial": (1, 1, 0)}


def test_a_run_cut_short_leaves_findings_unanswered():
    key = [Answer("a.txt", LABEL_SECRET, "login", "Soleil2024")]
    candidates = [found("1", "a.txt", "Soleil2024"), found("2", "b.txt", "Rapport2019")]
    result = answers.score(candidates, key, ROOT, [said("2", LABEL_NOT_SECRET)])
    assert (result.unanswered, result.caught, result.flagged) == (1, 0, 0)


def test_score_prints_the_scanner_alone_then_each_layer(tmp_path, fake_betterleaks, capsys):
    corpus = tmp_path / "corpus"
    (corpus / "files").mkdir(parents=True)
    (corpus / "files" / "a.txt").write_text("password: Welcome1!")
    (corpus / "files" / "b.txt").write_text("nothing here")
    answers.write_answers(corpus / "answers.jsonl", [
        Answer("a.txt", LABEL_SECRET, "label", "Welcome1!"),
        Answer("b.txt", LABEL_SECRET, "label", "Hidden2024!"),
    ])
    scan, _ = workspace.scan(corpus / "files")
    assert json.loads(scan.with_suffix(".json").read_text())["location"]
    assert main(["score", str(scan)]) == 0
    out = capsys.readouterr().out
    assert "2 secrets in the key, 0 other answers; 1 findings; no model asked yet" in out
    assert "scanner alone              1.000   0.500   (1 of 2 secrets, 1 flagged)" in out

    # once a model answered, its row comes under what the layers without one leave
    reply = json.dumps({"verdict": "not_secret", "confidence": 0.9, "reason": "a test"})
    model = triage.Provider("local", "fake-model", hosted=False,
                            ask=lambda system, user: triage.Reply(reply))
    workspace.run_triage(workspace.start_triage(scan, model, exposure="clear"), model)
    assert main(["score", str(scan)]) == 0
    out = capsys.readouterr().out
    assert "1 findings; fake-model, prompt" in out
    assert "+ prefilter, settle        1.000   0.500   (1 of 2 secrets, 1 flagged)" in out
    assert "+ the model                0.000   0.000   (0 of 2 secrets, 0 flagged)" in out

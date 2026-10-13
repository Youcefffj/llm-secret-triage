import csv
import io

from secret_triage import report
from secret_triage.models import Candidate, Verdict


def candidate(number, match, label=None):
    return Candidate(f"{number:016d}", "gitleaks", "filesystem", f"share/{number}.txt", 3,
                     "password-assignment", match, f"password = {match}", label=label)


def verdict(candidate_id, answer, reason="a password in a script"):
    return Verdict(candidate_id, answer, 0.9, reason, None, True, 400, 40, None, 5.0, 5.0)


def rows(text, delimiter=","):
    assert text.startswith("﻿")  # Excel reads the accents right
    return list(csv.reader(io.StringIO(text[1:]), delimiter=delimiter))


def test_what_to_fix_confirmed_first_then_what_only_the_model_flagged():
    candidates = [
        candidate(1, "Soleil2024"),  # the model says secret, nobody looked
        candidate(2, "Welcome1!", label="secret"),  # confirmed by a human
        candidate(3, "Hiver-2023", label="not_secret"),  # the model said secret, a human didn't
        candidate(4, "Bonjour2025"),  # the model says not a secret
    ]
    verdicts = {
        "0000000000000001": verdict("0000000000000001", "secret"),
        "0000000000000003": verdict("0000000000000003", "secret"),
        "0000000000000004": verdict("0000000000000004", "not_secret"),
    }
    table = rows(report.to_fix_csv(candidates, verdicts))

    assert table[0] == [
        "Status", "File", "Line", "Rule", "Value (masked)", "Model", "Confidence", "Why"
    ]
    assert [(row[0], row[1]) for row in table[1:]] == [
        ("confirmed", "share/2.txt"),
        ("model says secret, not reviewed", "share/1.txt"),
    ]


def test_no_raw_value_leaves_in_the_file_not_even_quoted_by_the_model():
    found = candidate(1, "Soleil2024", label="secret")
    quoted = verdict(found.id, "secret", reason="Soleil2024 is a seasonal password")
    text = report.to_fix_csv([found], {found.id: quoted})
    assert "Soleil2024" not in text
    assert "********** is a seasonal password" in text


def test_in_french_the_columns_and_the_separator_are_french_excels():
    table = rows(report.to_fix_csv([candidate(1, "Welcome1!", label="secret")], {}, lang="fr"),
                 delimiter=";")
    assert table[0][:3] == ["Statut", "Fichier", "Ligne"]
    assert table[1][0] == "confirmé"

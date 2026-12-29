import csv
import io
from dataclasses import replace

import pytest

from secret_triage import findings, report, settle, workspace
from secret_triage.findings import Finding
from secret_triage.models import Candidate, Verdict


def finding(match, status="confirmed", reason="", note="", settled=None):
    candidate = Candidate("0000000000000001", "betterleaks", "filesystem", "share/it/deploy.ps1", 3,
                          "password-assignment", match, f"password = {match}")
    scan = workspace.ScanInfo(
        path=None, location="/mnt/share", source_id="s1", source_name="IT share", type="folder",
        started_at="", finished_at="", files_read=1, unread=0, findings=1,
    )
    verdict = Verdict(candidate.id, "secret", 0.9, reason, None, True, 1, 1, None, 1.0, 1.0)
    return Finding(
        "f", candidate, scan, status, note, "2026-10-14T10:00:00", verdict, settled, True, None
    )


def rows(text, delimiter=","):
    assert text.startswith("﻿")  # Excel reads the accents right
    return list(csv.reader(io.StringIO(text[1:]), delimiter=delimiter))


def test_one_row_per_finding_with_where_it_is_and_what_was_decided():
    table = rows(report.findings_csv([finding("Welcome1!", note="ticket INC-42")]))
    assert table[0][:4] == ["Status", "Source", "File", "Line"]
    assert table[1][:6] == ["confirmed", "IT share", "share/it/deploy.ps1", "3",
                            "password-assignment", "*********"]
    assert table[1][6:9] == ["secret", "model", "0.90"]
    assert table[1][10] == "ticket INC-42"


def test_a_finding_settled_without_a_model_says_how():
    settled = settle.Settled("not_secret", settle.HOUSE, "Matricules")
    table = rows(report.findings_csv([finding("F63371", settled=settled)], lang="fr"), ";")
    assert table[1][6:9] == ["not_secret", "format maison Matricules", ""]


def test_no_raw_value_leaves_in_the_file_not_even_quoted():
    text = report.findings_csv(
        [finding("Soleil2024", reason="Soleil2024 is a seasonal password", note="was Soleil2024")]
    )
    assert "Soleil2024" not in text
    assert "********** is a seasonal password" in text


def test_in_french_the_words_and_the_separator_are_french_excels():
    table = rows(report.findings_csv([finding("Welcome1!", status="accepted")], lang="fr"), ";")
    assert table[0][:3] == ["Statut", "Source", "Fichier"]
    assert table[1][0] == "risque accepté"


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_status_has_its_words(lang):
    every = [finding("Welcome1!", status=status) for status in findings.STATUSES]
    text = report.findings_csv(every, lang=lang)
    assert len(rows(text, ";" if lang == "fr" else ",")) == len(findings.STATUSES) + 1


def test_what_the_sources_know_of_the_files_gets_a_column_each():
    who = finding("Welcome1!")
    who = replace(who, candidate=replace(
        who.candidate, about={"created_by": "Lea Roux <lea@corp.fr>", "department": "IT"}
    ))
    table = rows(report.findings_csv([who, finding("Soleil2024")], lang="fr"), ";")
    assert table[0][-2:] == ["Créé par", "department"]  # known ones named, others as they are
    assert table[1][-2:] == ["Lea Roux <lea@corp.fr>", "IT"]
    assert table[2][-2:] == ["", ""]  # a file the source said nothing of
    assert len(table[0]) == len(report.COLUMNS) + 2

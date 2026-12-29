"""Renderers: the findings as a CSV a spreadsheet opens as it is.

To add a column, add a line to COLUMNS. What a source knows about a file (who
made it, who changed it last, or any key a source adds) comes after them, one
column per key, without touching this file.
"""

import csv
import io
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from . import settle
from .findings import Finding
from .models import Verdict
from .sources import CREATED_BY, MODIFIED_AT, MODIFIED_BY


@dataclass(frozen=True)
class Column:
    en: str                             # the header, in English
    fr: str                             # and in French
    cell: Callable[[Finding, str], object]  # (finding, language) → what the cell holds


_STATUS = {
    "en": {"new": "new", "confirmed": "confirmed", "sensitive": "sensitive, not a password",
           "false_positive": "false positive",
           "fixed": "fixed", "accepted": "risk accepted"},
    "fr": {"new": "nouveau", "confirmed": "confirmé", "sensitive": "sensible, pas un mot de passe",
           "false_positive": "faux positif",
           "fixed": "corrigé", "accepted": "risque accepté"},
}
_BY = {
    "en": {"model": "model", settle.FORMAT: "known format", settle.LABEL: "next to its label",
           settle.RANDOM: "random string", settle.HOUSE: "house format"},
    "fr": {"model": "modèle", settle.FORMAT: "format connu", settle.LABEL: "à côté de son libellé",
           settle.RANDOM: "chaîne aléatoire", settle.HOUSE: "format maison"},
}


def _asked(finding: Finding) -> Verdict | None:
    """The model's answer, when it's what decided: not for a finding settled without one."""
    return finding.verdict if finding.settled is None else None


def _verdict(finding: Finding, lang: str) -> str:
    if finding.settled is not None:
        return finding.settled.verdict
    return (finding.verdict.verdict or "") if finding.verdict else ""


def _decided_by(finding: Finding, lang: str) -> str:
    if finding.settled is not None:
        by = _BY[lang][finding.settled.by]
        return f"{by} {finding.settled.name}" if finding.settled.name else by
    return _BY[lang]["model"] if finding.verdict else ""


def _confidence(finding: Finding, lang: str) -> str:
    asked = _asked(finding)
    return f"{asked.confidence:.2f}" if asked and asked.confidence is not None else ""


def _masked(finding: Finding, text: str) -> str:
    """`text` with the finding's raw value masked: a model, or a person, may have quoted it."""
    return text.replace(finding.candidate.match, finding.candidate.match_masked)


COLUMNS = (
    Column("Status", "Statut", lambda f, lang: _STATUS[lang][f.status]),
    Column("Source", "Source", lambda f, lang: f.scan.source_name or f.scan.location),
    Column("File", "Fichier", lambda f, lang: f.candidate.path),
    Column("Line", "Ligne", lambda f, lang: f.candidate.line),
    Column("Type", "Type", lambda f, lang: f.candidate.rule),
    Column("Value (masked)", "Valeur (masquée)", lambda f, lang: f.candidate.match_masked),
    Column("Verdict", "Verdict", _verdict),
    Column("Decided by", "Décidé par", _decided_by),
    Column("Confidence", "Confiance", _confidence),
    Column("Model's reason", "Raison du modèle",
           lambda f, lang: _masked(f, _asked(f).reason) if _asked(f) else ""),
    Column("Note", "Note", lambda f, lang: _masked(f, f.note)),
    Column("Updated", "Mis à jour", lambda f, lang: f.updated_at),
)

# headers for what sources tell about a file, in this order. Another key is its own header
_ABOUT = {
    CREATED_BY: ("Created by", "Créé par"),
    MODIFIED_BY: ("Last modified by", "Modifié en dernier par"),
    MODIFIED_AT: ("Last modified", "Modifié le"),
    "commit": ("Commit", "Commit"),
    "added_at": ("Added on", "Ajouté le"),
}


def findings_csv(found: Iterable[Finding], *, lang: str = "en") -> str:
    """One row per finding. Values masked: the file is meant to be passed around (invariant 2).

    In French the separator is the ; French Excel expects, and the BOM makes Excel
    read the accents right.
    """
    lang = lang if lang in _STATUS else "en"
    found = list(found)
    told = {key for finding in found for key in finding.candidate.about}
    keys = [key for key in _ABOUT if key in told] + sorted(told - set(_ABOUT))
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";" if lang == "fr" else ",", lineterminator="\r\n")
    writer.writerow(
        [getattr(column, lang) for column in COLUMNS]
        + [_ABOUT.get(key, (key, key))[lang == "fr"] for key in keys]
    )
    for finding in found:
        writer.writerow(
            [column.cell(finding, lang) for column in COLUMNS]
            + [finding.candidate.about.get(key, "") for key in keys]
        )
    return "﻿" + out.getvalue()

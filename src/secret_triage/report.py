"""Renderers: the findings as a CSV a spreadsheet opens as it is."""

import csv
import io
from collections.abc import Iterable

from .findings import Finding

_HEADERS = {
    "en": ["Status", "Source", "File", "Line", "Type", "Value (masked)", "Model",
           "Confidence", "Model's reason", "Note", "Updated"],
    "fr": ["Statut", "Source", "Fichier", "Ligne", "Type", "Valeur (masquée)", "Modèle",
           "Confiance", "Raison du modèle", "Note", "Mis à jour"],
}
_STATUS = {
    "en": {"new": "new", "confirmed": "confirmed", "false_positive": "false positive",
           "fixed": "fixed", "accepted": "risk accepted"},
    "fr": {"new": "nouveau", "confirmed": "confirmé", "false_positive": "faux positif",
           "fixed": "corrigé", "accepted": "risque accepté"},
}


def findings_csv(found: Iterable[Finding], *, lang: str = "en") -> str:
    """One row per finding. Values masked: the file is meant to be passed around (invariant 2).

    In French the separator is the ; French Excel expects, and the BOM makes Excel
    read the accents right.
    """
    lang = lang if lang in _HEADERS else "en"
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";" if lang == "fr" else ",", lineterminator="\r\n")
    writer.writerow(_HEADERS[lang])
    for finding in found:
        candidate, verdict = finding.candidate, finding.verdict
        reason = verdict.reason if verdict else ""
        writer.writerow(
            [
                _STATUS[lang][finding.status],
                finding.scan.source_name or finding.scan.location,
                candidate.path,
                candidate.line,
                candidate.rule,
                candidate.match_masked,
                (verdict.verdict or "") if verdict else "",
                f"{verdict.confidence:.2f}" if verdict and verdict.confidence is not None else "",
                # a local model saw the raw value and may quote it back
                reason.replace(candidate.match, candidate.match_masked),
                finding.note.replace(candidate.match, candidate.match_masked),
                finding.updated_at,
            ]
        )
    return "\ufeff" + out.getvalue()

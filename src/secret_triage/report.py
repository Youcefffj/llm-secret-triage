"""Renderers: the list of what to fix, as a CSV a spreadsheet opens as it is."""

import csv
import io
from collections.abc import Iterable, Mapping

from .models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate, Verdict

_HEADERS = {
    "en": ["Status", "File", "Line", "Rule", "Value (masked)", "Model", "Confidence", "Why"],
    "fr": ["Statut", "Fichier", "Ligne", "Règle", "Valeur (masquée)", "Modèle", "Confiance",
           "Pourquoi"],
}
_STATUS = {
    "en": {"confirmed": "confirmed", "model": "model says secret, not reviewed"},
    "fr": {"confirmed": "confirmé", "model": "secret selon le modèle, non relu"},
}


def to_fix_csv(
    candidates: Iterable[Candidate], verdicts: Mapping[str, Verdict], *, lang: str = "en"
) -> str:
    """Every finding a human called a secret, then those only the model flagged.

    Values and context are masked: the file is meant to be passed around, the raw
    values stay in the scan (invariant 2). In French the separator is the ;
    French Excel expects, and the BOM makes Excel read the accents right.
    """
    lang = lang if lang in _HEADERS else "en"
    confirmed, flagged = [], []
    for candidate in candidates:
        verdict = verdicts.get(candidate.id)
        if candidate.label == LABEL_SECRET:
            confirmed.append((candidate, verdict))
        elif candidate.label != LABEL_NOT_SECRET and verdict and verdict.verdict == LABEL_SECRET:
            flagged.append((candidate, verdict))
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";" if lang == "fr" else ",", lineterminator="\r\n")
    writer.writerow(_HEADERS[lang])
    for status, rows in (("confirmed", confirmed), ("model", flagged)):
        for candidate, verdict in rows:
            writer.writerow(
                [
                    _STATUS[lang][status],
                    candidate.path,
                    candidate.line,
                    candidate.rule,
                    candidate.match_masked,
                    (verdict.verdict or "") if verdict else "",
                    _confidence(verdict),
                    # a local model saw the raw value and may quote it back
                    (verdict.reason if verdict else "").replace(
                        candidate.match, candidate.match_masked
                    ),
                ]
            )
    return "\ufeff" + out.getvalue()


def _confidence(verdict: Verdict | None) -> str:
    return f"{verdict.confidence:.2f}" if verdict and verdict.confidence is not None else ""

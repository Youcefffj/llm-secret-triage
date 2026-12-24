"""Renderers: the findings as a CSV a spreadsheet opens as it is."""

import csv
import io
from collections.abc import Iterable

from . import settle
from .findings import Finding

_HEADERS = {
    "en": ["Status", "Source", "File", "Line", "Type", "Value (masked)", "Verdict", "Decided by",
           "Confidence", "Model's reason", "Note", "Updated"],
    "fr": ["Statut", "Source", "Fichier", "Ligne", "Type", "Valeur (masquée)", "Verdict",
           "Décidé par", "Confiance", "Raison du modèle", "Note", "Mis à jour"],
}
_BY = {
    "en": {"model": "model", settle.FORMAT: "known format", settle.LABEL: "next to its label",
           settle.RANDOM: "random string", settle.HOUSE: "house format"},
    "fr": {"model": "modèle", settle.FORMAT: "format connu", settle.LABEL: "à côté de son libellé",
           settle.RANDOM: "chaîne aléatoire", settle.HOUSE: "format maison"},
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
        candidate, verdict, settled = finding.candidate, finding.verdict, finding.settled
        asked = verdict if not settled else None  # the model's answer, when it's what decided
        reason = asked.reason if asked else ""
        if settled:
            decided, by = settled.verdict, _BY[lang][settled.by]
            by += f" {settled.name}" if settled.name else ""
        elif verdict:
            decided, by = verdict.verdict or "", _BY[lang]["model"]
        else:
            decided, by = "", ""
        writer.writerow(
            [
                _STATUS[lang][finding.status],
                finding.scan.source_name or finding.scan.location,
                candidate.path,
                candidate.line,
                candidate.rule,
                candidate.match_masked,
                decided,
                by,
                f"{asked.confidence:.2f}" if asked and asked.confidence is not None else "",
                # a local model saw the raw value and may quote it back
                reason.replace(candidate.match, candidate.match_masked),
                finding.note.replace(candidate.match, candidate.match_masked),
                finding.updated_at,
            ]
        )
    return "\ufeff" + out.getvalue()

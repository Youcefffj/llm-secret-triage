"""Where each finding stands now, across every place scanned, and the numbers that sum it up.

The latest scan of a place is what is there now. A finding is known from one scan
to the next by its fingerprint, its file and its value, so a status given once
(confirmed, false positive, fixed...) stays when the place is scanned again.
Statuses live in states.json in the data folder. The finding's label in its scan
file follows the status, so the reviewed scans stay a labelled corpus.
"""

import hashlib
import json
import threading
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import config, labeler, prefilter, registry, settle, workspace
from .models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate, Verdict, read_jsonl

NEW = "new"                         # nobody looked yet
CONFIRMED = "confirmed"             # a real secret, still to fix
FALSE_POSITIVE = "false_positive"   # not a secret
SENSITIVE = "sensitive"             # not a password, still data that has no business there
FIXED = "fixed"                     # was real, has been dealt with
ACCEPTED = "accepted"               # real, and left as it is on purpose
STATUSES = (NEW, CONFIRMED, SENSITIVE, FALSE_POSITIVE, FIXED, ACCEPTED)
OPEN = (NEW, CONFIRMED, SENSITIVE)  # what still asks for someone's time

_LABELS = {
    NEW: None,
    CONFIRMED: LABEL_SECRET,
    FIXED: LABEL_SECRET,
    ACCEPTED: LABEL_SECRET,
    FALSE_POSITIVE: LABEL_NOT_SECRET,
    SENSITIVE: LABEL_NOT_SECRET,    # the corpus measures passwords: this one isn't
}


@dataclass(frozen=True)
class Finding:
    fingerprint: str
    candidate: Candidate
    scan: workspace.ScanInfo
    status: str
    note: str
    updated_at: str
    verdict: Verdict | None         # the model's, from the scan's latest triage
    settled: settle.Settled | None  # what it is without a model: a key's format, a house format
    kept: bool                      # False: the prefilter or a house format set it aside
    dropped_by: str | None          # the prefilter's rule, or settle.HOUSE


def fingerprint(candidate: Candidate) -> str:
    """Same file, same value: the same finding, whatever line it moved to."""
    return hashlib.sha256(f"{candidate.path}\0{candidate.match}".encode()).hexdigest()[:16]


def _states_file() -> Path:
    return config.data_dir() / "states.json"


def _states() -> dict[str, dict]:
    path = _states_file()
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def latest_scans() -> list[workspace.ScanInfo]:
    """The latest scan of each place, the latest first."""
    seen: set[str] = set()
    latest = []
    for info in workspace.scans():
        place = info.location or str(info.path)
        if place not in seen:
            seen.add(place)
            latest.append(info)
    return latest


def current() -> list[Finding]:
    """Every finding of the latest scan of each place, with its status and the model's view."""
    states = _states()
    house = registry.house_formats()
    found = []
    for info in latest_scans():
        run = workspace.latest_run(info.path)
        verdicts = {verdict.candidate_id: verdict for verdict in run[1]} if run else {}
        candidates = list(read_jsonl(info.path))
        # a value is asked once per scan (workspace.start_triage): the answer holds wherever it is
        by_value = {c.match: verdicts[c.id] for c in candidates if c.id in verdicts}
        for candidate in candidates:
            mark = fingerprint(candidate)
            state = states.get(mark, {})
            decision = prefilter.decide(candidate.match)
            settled = settle.settle(candidate, house)
            set_aside = settled is not None and settled.verdict == LABEL_NOT_SECRET
            found.append(
                Finding(
                    fingerprint=mark,
                    candidate=candidate,
                    scan=info,
                    status=state.get("status") or _from_label(candidate.label),
                    note=state.get("note", ""),
                    updated_at=state.get("updated_at", ""),
                    verdict=verdicts.get(candidate.id) or by_value.get(candidate.match),
                    settled=settled,
                    kept=decision.kept and not set_aside,
                    dropped_by=decision.reason or (settle.HOUSE if set_aside else None),
                )
            )
    return found


def _from_label(label: str | None) -> str:
    # a scan reviewed in the terminal before statuses existed
    return {LABEL_SECRET: CONFIRMED, LABEL_NOT_SECRET: FALSE_POSITIVE}.get(label or "", NEW)


# the UI answers each request in its own thread: one change of the states at a time
_writing = threading.Lock()


def set_status(marks: Iterable[str], status: str, note: str | None = None) -> int:
    """Give these findings a status, and a note if one is given. Returns how many changed."""
    if status not in STATUSES:
        raise ValueError(f"not a status: {status!r}")
    with _writing:
        by_mark = {finding.fingerprint: finding for finding in current()}
        marks = list(dict.fromkeys(marks))
        unknown = [mark for mark in marks if mark not in by_mark]
        if unknown:
            raise KeyError(f"no current finding {', '.join(unknown)}")
        states = _states()
        now = datetime.now().isoformat(timespec="seconds")
        labels: dict[Path, dict[str, str | None]] = {}
        for mark in marks:
            entry = states.setdefault(mark, {})
            entry.update(status=status, updated_at=now)
            if note is not None:
                entry["note"] = note
            finding = by_mark[mark]
            labels.setdefault(finding.scan.path, {})[finding.candidate.id] = _LABELS[status]
        _save(states)
        for path, changes in labels.items():
            labeler.set_labels(path, changes)
        return len(marks)


def set_note(mark: str, note: str) -> None:
    """Keep a note on a finding, its status untouched."""
    with _writing:
        finding = next((f for f in current() if f.fingerprint == mark), None)
        if finding is None:
            raise KeyError(f"no current finding {mark}")
        states = _states()
        entry = states.setdefault(mark, {"status": finding.status})
        entry.update(note=note, updated_at=datetime.now().isoformat(timespec="seconds"))
        _save(states)


def _save(states: dict[str, dict]) -> None:
    config.private(config.data_dir())
    path = _states_file()
    partial = path.with_name(path.name + ".tmp")
    partial.write_text(json.dumps(states, indent=1), encoding="utf-8")
    partial.replace(path)


@dataclass(frozen=True)
class Overview:
    """The numbers the dashboard draws, over the current findings."""

    by_status: dict[str, int]               # findings the prefilter keeps, or a human judged
    set_aside: int                          # dropped by the prefilter, nobody looked
    by_type: list[tuple[str, int]]          # rule, open findings, most first
    by_source: list[tuple[str, int, int]]   # place, open, all
    by_verdict: dict[str, int]              # secret, not_secret, failed, untriaged: on open ones
    settled: dict[str, int] = field(default_factory=dict)  # open ones settled, by how
    to_review: int = 0                      # values called secrets nobody judged yet
    trend: list[dict] = field(default_factory=list)     # one point per scan, oldest first
    unread: dict[str, int] = field(default_factory=dict)  # reason, files, over the latest scans
    places: int = 0
    scans: int = 0
    files_read: int = 0


def verdict_of(finding: Finding) -> str:
    """secret or not_secret, settled or the model's; failed; untriaged: nobody was asked yet."""
    if finding.settled is not None:
        return finding.settled.verdict
    if finding.verdict is None:
        return "untriaged"
    return finding.verdict.verdict or "failed"


def overview(found: list[Finding]) -> Overview:
    counted = [f for f in found if f.kept or f.status != NEW]
    open_ones = [f for f in counted if f.status in OPEN]
    by_status = Counter(f.status for f in counted)
    by_source: dict[str, list[int]] = {}
    for finding in counted:
        place = finding.scan.source_name or finding.scan.location or finding.scan.path.stem
        totals = by_source.setdefault(place, [0, 0])
        totals[0] += finding.status in OPEN
        totals[1] += 1
    verdicts = Counter(verdict_of(f) for f in open_ones)
    unread: Counter[str] = Counter()
    latest = latest_scans()
    for info in latest:
        unread.update(entry.reason for entry in workspace.unread(info.path))
    every_scan = workspace.scans()
    return Overview(
        by_status={status: by_status[status] for status in STATUSES},
        set_aside=sum(1 for f in found if not f.kept and f.status == NEW),
        by_type=Counter(f.candidate.rule for f in open_ones).most_common(),
        by_source=sorted(
            ((place, totals[0], totals[1]) for place, totals in by_source.items()),
            key=lambda row: (-row[1], -row[2], row[0]),
        ),
        by_verdict={key: verdicts[key] for key in ("secret", "not_secret", "failed", "untriaged")},
        settled=dict(Counter(f.settled.by for f in open_ones if f.settled).most_common()),
        to_review=len({
            f.candidate.match for f in found
            if f.kept and f.status == NEW and verdict_of(f) == "secret"
        }),
        trend=[
            {
                "started_at": info.started_at,
                "place": info.source_name or info.location or info.path.stem,
                "findings": info.findings,
            }
            for info in reversed(every_scan)
        ],
        unread=dict(unread.most_common()),
        places=len(latest),
        scans=len(every_scan),
        files_read=sum(info.files_read or 0 for info in latest),
    )

"""A corpus's answer key, and how a scan and its triage did against it.

A corpus built from real files (GovDocs1 with passwords planted in it, CredData)
comes with the list of values it holds and what each one is. A finding is matched
to an answer by its file, then by its value, or by its line when the key gives no
value. A finding no answer covers is taken for not a secret: a password is not
expected in GovDocs1's public documents nor on CredData's unmarked lines, though
it isn't ruled out. Recall counts every secret of the key, the scanner's misses too.
"""

import json
import os
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import metrics, settle
from .models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate, Verdict

UNDECIDED = ""  # an answer whoever marked it up didn't settle: its findings are left out


@dataclass(frozen=True)
class Answer:
    path: str            # the file, relative to the corpus's files folder, / separated
    label: str           # LABEL_SECRET, LABEL_NOT_SECRET or UNDECIDED
    kind: str            # what it is: how it was planted, or CredData's category
    value: str = ""      # the value, when the key knows it
    line_start: int = 0  # the lines it is on, the first being 1. 0: anywhere in the file
    line_end: int = 0


def write_answers(path: Path, answers: Iterable[Answer]) -> int:
    lines = [json.dumps(asdict(answer), ensure_ascii=False) for answer in answers]
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return len(lines)


def read_answers(path: Path) -> list[Answer]:
    with path.open(encoding="utf-8") as lines:
        return [Answer(**json.loads(line)) for line in lines if line.strip()]


def _relative(path: str, root: str) -> str:
    try:
        return Path(os.path.relpath(path, root)).as_posix()
    except ValueError:  # another drive, on Windows
        return Path(path).as_posix()


def _covers(answer: Answer, candidate: Candidate) -> bool:
    if answer.line_start and not answer.line_start <= candidate.line <= answer.line_end:
        return False
    if not answer.value:
        return True
    # a part of the value is found too: whoever reads the finding sees the password
    return answer.value in candidate.match or candidate.match in answer.value


def match(
    candidates: Iterable[Candidate], answers: Iterable[Answer], root: str
) -> dict[str, Answer | None]:
    """The answer each candidate is, by id: the exact value first, then a secret. None: none."""
    in_file: dict[str, list[Answer]] = {}
    for answer in answers:
        in_file.setdefault(answer.path, []).append(answer)
    found: dict[str, Answer | None] = {}
    for candidate in candidates:
        here = in_file.get(_relative(candidate.path, root), [])
        covering = [answer for answer in here if _covers(answer, candidate)]
        covering.sort(key=lambda a: (a.value != candidate.match, a.label != LABEL_SECRET))
        found[candidate.id] = covering[0] if covering else None
    return found


@dataclass(frozen=True)
class KindScore:
    kind: str
    label: str
    answers: int    # in the key
    found: int      # found by the scanner
    flagged: int    # called secrets once every layer had its say


@dataclass(frozen=True)
class Score:
    secrets: int                # secrets in the key
    found: int                  # of them, found by the scanner
    caught: int                 # of them, still called secrets at the end
    candidates: int             # findings of the scan, those of undecided answers left out
    true_candidates: int        # of them, a secret of the key
    flagged: int                # of them, called secrets at the end
    flagged_right: int          # of those, a secret of the key
    unanswered: int             # findings nobody answered for: the run was cut short
    kinds: list[KindScore] = field(default_factory=list)
    tiers: dict[str, tuple[int, int]] = field(default_factory=dict)  # by: flagged, right

    @property
    def scanner_recall(self) -> float:
        return self.found / self.secrets if self.secrets else 1.0

    @property
    def scanner_precision(self) -> float:
        return self.true_candidates / self.candidates if self.candidates else 0.0

    @property
    def recall(self) -> float:
        return self.caught / self.secrets if self.secrets else 1.0

    @property
    def precision(self) -> float:
        return self.flagged_right / self.flagged if self.flagged else 0.0


def score(
    candidates: Sequence[Candidate],
    answers: Sequence[Answer],
    root: str,
    verdicts: Iterable[Verdict] = (),
    *,
    include_dropped: bool = False,
    house: Sequence[settle.HouseFormat] = (),
) -> Score:
    """The scan of `root` and its triage against the key. No verdicts: the scanner alone."""
    verdicts = list(verdicts)
    matched = match(candidates, answers, root)
    calls = metrics.final_calls(candidates, verdicts, include_dropped=include_dropped, house=house)
    if not verdicts:  # nothing asked yet: what the layers without a model leave
        calls = {key: call or LABEL_SECRET for key, call in calls.items()}
    counted = [c for c in candidates if (matched[c.id] or _NOBODY).label != UNDECIDED]

    def is_secret(candidate: Candidate) -> bool:
        return (matched[candidate.id] or _NOBODY).label == LABEL_SECRET

    found = {id(matched[c.id]) for c in counted if is_secret(c)}
    caught = {id(matched[c.id]) for c in counted if is_secret(c) and calls[c.id] == LABEL_SECRET}
    flagged = [c for c in counted if calls[c.id] == LABEL_SECRET]
    tiers: dict[str, list[int]] = {}
    for candidate in flagged:
        settled = settle.settle(candidate, house)
        by = settled.by if settled else "model"
        tier = tiers.setdefault(by, [0, 0])
        tier[0] += 1
        tier[1] += is_secret(candidate)
    return Score(
        secrets=sum(answer.label == LABEL_SECRET for answer in answers),
        found=len(found),
        caught=len(caught),
        candidates=len(counted),
        true_candidates=sum(map(is_secret, counted)),
        flagged=len(flagged),
        flagged_right=sum(map(is_secret, flagged)),
        unanswered=sum(calls[c.id] is None for c in counted),
        kinds=_kinds(answers, counted, matched, calls),
        tiers={by: (n, right) for by, (n, right) in sorted(tiers.items())},
    )


_NOBODY = Answer("", LABEL_NOT_SECRET, "")


def _kinds(
    answers: Sequence[Answer],
    candidates: Sequence[Candidate],
    matched: Mapping[str, Answer | None],
    calls: Mapping[str, str | None],
) -> list[KindScore]:
    found: dict[int, bool] = {}  # answer → called a secret by some finding
    for candidate in candidates:
        answer = matched[candidate.id]
        if answer is not None:
            found[id(answer)] = found.get(id(answer), False) or calls[candidate.id] == LABEL_SECRET
    totals: Counter[tuple[str, str]] = Counter()
    seen: Counter[tuple[str, str]] = Counter()
    flagged: Counter[tuple[str, str]] = Counter()
    for answer in answers:
        if answer.label == UNDECIDED:
            continue
        key = (answer.kind, answer.label)
        totals[key] += 1
        seen[key] += id(answer) in found
        flagged[key] += found.get(id(answer), False)
    return [
        KindScore(kind, label, totals[kind, label], seen[kind, label], flagged[kind, label])
        for kind, label in sorted(totals, key=lambda key: (key[1] != LABEL_SECRET, key[0]))
    ]

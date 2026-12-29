"""Run betterleaks over extracted texts and turn what it reports into Candidates.

The candidate's value is betterleaks' `Secret` (the value alone), never its `Match`,
which carries the label too: the prefilter must not see the label (invariant 3).

betterleaks reads files, so each text is written to a private temporary folder for
the run, and the folder is deleted as soon as betterleaks is done with it.

It can also try each key it finds against the key's provider: that is never asked
for here (invariant 7).
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Sequence
from pathlib import Path

from .. import config
from ..models import Candidate
from ..sources import CREATED_BY, known, person

# chars kept on each side of a finding, so the reviewer sees what the value belongs to
CONTEXT_CHARS = 100

# the password rules, on top of betterleaks' own (see the file for why)
_CONFIG = Path(__file__).with_name("betterleaks.toml")

# that file's wide net: every word shaped like a password, label or not. A very
# random one is a random string, settled without a model; the rest is the model's
PASSWORD_SHAPED = "password-shaped"
RANDOM_STRING = "random-string"
WIDE_NET = (PASSWORD_SHAPED, RANDOM_STRING)
# a file where the wide net finds more values than this is data: figures, codes, ids. Its
# wide-net values are left out, what the other rules find in it stays. Measured on a
# thousand GovDocs1 documents, 53,413 values for the model became 10,107, and on 300
# CredData files 6,328 became 4,238, no secret of either lost (at 100, CredData lost 20)
WIDE_NET_PER_FILE = 200

# that file's other rules: the value they give has its label and quotes left out
OWN_RULES = frozenset(
    re.findall(r'^id = "([^"]+)"$', _CONFIG.read_text("utf-8"), re.M)
) - set(WIDE_NET)

# never --validation, which calls the provider with each key found (invariant 7), nor
# --unsafe-auto-load-config, which would take the rules from a file in the share
_FLAGS = (
    "--config", str(_CONFIG),
    "--report-format", "json",
    "--report-path", "-",  # report on stdout: no file of raw values left behind
    "--exit-code", "0",  # finding something is not a failure
    "--no-banner",
    "--log-level", "error",
)


class BetterleaksError(RuntimeError):
    """betterleaks is missing, or it failed."""


def find_binary() -> str:
    """Where betterleaks is: the copy `secret-triage setup` fetched, else the one on the PATH."""
    fetched = config.tools_dir() / ("betterleaks.exe" if sys.platform == "win32" else "betterleaks")
    if fetched.is_file():
        return str(fetched)
    binary = shutil.which("betterleaks")
    if binary is None:
        raise BetterleaksError(
            "betterleaks not found: run `secret-triage setup`, or install it from "
            "https://github.com/betterleaks/betterleaks/releases"
        )
    return binary


def scan(documents: Sequence[tuple[str, str]]) -> list[Candidate]:
    """Every finding in the (path, text) pairs, in path order, one per value and place."""
    binary = find_binary()
    with tempfile.TemporaryDirectory(prefix="secret-triage-") as folder:
        # named by position, not after the file: betterleaks skips some names (*.pdf, vendor/...)
        for index, (_, content) in enumerate(documents):
            (Path(folder) / f"{index}.txt").write_text(content, encoding="utf-8")
        result = subprocess.run(
            [binary, "dir", folder, *_FLAGS],
            capture_output=True,
            encoding="utf-8",
        )
    if result.returncode != 0:
        raise BetterleaksError(
            result.stderr.strip() or f"betterleaks exited with {result.returncode}"
        )
    return parse_report(result.stdout, documents)


def scan_git(repo: Path, label: str) -> list[Candidate]:
    """Every finding in every commit of every branch of the clone at `repo`.

    A finding's path is `<label>/<file>@<commit>`: the commit that added the
    value, which may have been removed since. Its context comes from the file as
    it was in that commit, and its author is the one who made it.
    """
    result = subprocess.run(
        # every branch, not only the checked-out one
        [find_binary(), "git", str(repo), "--log-opts", "--all", *_FLAGS],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        raise BetterleaksError(
            result.stderr.strip() or f"betterleaks exited with {result.returncode}"
        )
    found = []
    for finding in json.loads(result.stdout or "[]"):
        commit, file = finding.get("Commit", ""), finding["File"]
        path = f"{label}/{file}@{commit[:8]}"
        line, secret = finding["StartLine"], finding["Secret"]
        content = _at_commit(repo, commit, file)
        context = _context(content, _line_starts(content), line, secret) if content else None
        found.append(Candidate(
            id=hashlib.sha256(f"{path}:{line}:{secret}".encode()).hexdigest()[:16],
            detector="betterleaks",
            source="git",
            path=path,
            line=line,
            rule=finding["RuleID"],
            match=secret,
            context=context if context is not None else finding["Match"],
            about=known(**{
                CREATED_BY: person(finding.get("Author"), finding.get("Email")),
                "commit": commit,
                "added_at": finding.get("Date"),
            }),
        ))
    return _one_each(found)


def _at_commit(repo: Path, commit: str, file: str) -> str:
    """The file as it was in `commit`, or nothing if git can't say."""
    git = shutil.which("git")
    if not git or not commit:
        return ""
    shown = subprocess.run(
        [git, "-C", str(repo), "show", f"{commit}:{file}"],
        capture_output=True,
    )
    return shown.stdout.decode("utf-8", "replace") if shown.returncode == 0 else ""


def parse_report(report: str, documents: Sequence[tuple[str, str]]) -> list[Candidate]:
    """Turn betterleaks' JSON report on `documents`, written as <index>.txt, into Candidates."""
    found = []
    line_starts: dict[int, list[int]] = {}
    for finding in json.loads(report):
        index = int(Path(finding["File"]).stem)
        path, content = documents[index]
        line, secret = finding["StartLine"], finding["Secret"]
        if index not in line_starts:
            line_starts[index] = _line_starts(content)
        context = _context(content, line_starts[index], line, secret)
        found.append(Candidate(
            id=hashlib.sha256(f"{path}:{line}:{secret}".encode()).hexdigest()[:16],
            detector="betterleaks",
            source="filesystem",
            path=path,
            line=line,
            rule=finding["RuleID"],
            match=secret,
            context=context if context is not None else finding["Match"],
        ))
    return _one_each(found)


def _rank(rule: str) -> int:
    """Of two rules on one value, the lower is kept: ours, a key's own format, a generic
    one, then the wide net, which knows the least about what it found."""
    if rule in WIDE_NET:
        return 3
    if rule in OWN_RULES:
        return 0
    return 2 if rule.startswith("generic-") else 1


def _one_each(found: Iterable[Candidate]) -> list[Candidate]:
    """One finding per value and file, in path order, the wide net's left out of data files.

    Two rules on the same line whose values hold one another saw the same thing:
    the password rule's Welcome3! and the generic rule's “Welcome3!” are one thing
    to review, and the better rule's value is kept. A value seen again further in
    the file is the same finding (findings.fingerprint): its first place is kept.
    """
    kept: dict[tuple[str, int], list[Candidate]] = {}
    seen: set[tuple[str, str]] = set()
    for candidate in sorted(found, key=lambda c: (_rank(c.rule), len(c.match), c.line)):
        here = kept.setdefault((candidate.path, candidate.line), [])
        value = candidate.match
        if (candidate.path, value) in seen:
            continue
        if not any(value in other.match or other.match in value for other in here):
            here.append(candidate)
            seen.add((candidate.path, value))
    one_each = [candidate for here in kept.values() for candidate in here]
    wide: dict[str, int] = {}
    for candidate in one_each:
        if candidate.rule in WIDE_NET:
            wide[candidate.path] = wide.get(candidate.path, 0) + 1
    data = {path for path, count in wide.items() if count > WIDE_NET_PER_FILE}
    # betterleaks reports in whatever order its workers finish
    return sorted(
        (c for c in one_each if not (c.rule in WIDE_NET and c.path in data)),
        key=lambda candidate: (candidate.path, candidate.line),
    )


def _line_starts(content: str) -> list[int]:
    starts = [0]
    found = content.find("\n")
    while found >= 0:
        starts.append(found + 1)
        found = content.find("\n", found + 1)
    return starts


def _context(content: str, starts: list[int], line: int, secret: str) -> str | None:
    """CONTEXT_CHARS before the value on `line` (1-based), the value, CONTEXT_CHARS after."""
    offset = starts[min(line, len(starts)) - 1]
    at = content.find(secret, offset)
    if at < 0:  # betterleaks counted lines differently: take the first one in the text
        at = content.find(secret)
    if at < 0:
        return None
    return content[max(0, at - CONTEXT_CHARS) : at + len(secret) + CONTEXT_CHARS]

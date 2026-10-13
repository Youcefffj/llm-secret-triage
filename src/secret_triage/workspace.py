"""The data folder, as the CLI and the web UI both use it: what goes in, and finding it again.

  scans/<folder>-<time>.jsonl          the findings, raw values, labels as given
  scans/<folder>-<time>.json           what was scanned, when, how many files were read
  scans/<folder>-<time>-unread.txt     the files that could not be read, and why
  runs/<file>-<provider>-<model>-<prompt>-<time>.jsonl   a triage run on a scan or corpus
"""

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import config, pipeline, prefilter, prompts, triage
from .models import (
    Candidate,
    Run,
    Verdict,
    append_verdict,
    read_jsonl,
    read_run,
    write_jsonl,
    write_run,
)
from .sources import folder as folder_source


@dataclass(frozen=True)
class ScanInfo:
    """A scan as listed: the findings file and what the scan was."""

    path: Path
    folder: str             # what was scanned. empty for a file without its .json
    started_at: str
    files_read: int | None
    unread: int | None
    findings: int


def scan_folder(
    folder: Path, progress: Callable[[int], None] = lambda done: None
) -> tuple[Path, pipeline.Scan]:
    """Scan `folder` into the data folder. Returns the findings file and the scan."""
    started = datetime.now()
    scan = pipeline.run(folder_source.walk(folder), progress=progress)
    # timestamped, so a second scan never overwrites the labels of the first
    out = _new_file(config.scans_dir(), f"{folder.resolve().name}-{started:%Y%m%d-%H%M%S}")
    write_jsonl(out, scan.candidates)
    about = {
        "folder": str(folder.resolve()),
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": datetime.now().isoformat(timespec="seconds"),
        "files_read": scan.read,
        "unread": len(scan.unread),
    }
    out.with_suffix(".json").write_text(json.dumps(about, indent=1), encoding="utf-8")
    if scan.unread:
        # a password in one of these went unseen: the list says which ones to open by hand
        unread_list(out).write_text(
            "".join(
                f"{u.reason}\t{u.path}" + (f"\t{u.detail}" if u.detail else "") + "\n"
                for u in sorted(scan.unread, key=lambda u: (u.reason, u.path))
            ),
            encoding="utf-8",
        )
    return out, scan


def _new_file(folder: Path, name: str) -> Path:
    """A .jsonl in `folder` that doesn't exist yet: two started in the same second get -2, -3..."""
    config.private(folder)
    path, number = folder / f"{name}.jsonl", 1
    while path.exists():
        number += 1
        path = folder / f"{name}-{number}.jsonl"
    path.touch()  # taken now, before anything else can pick the same name
    return path


def _order(path: Path) -> tuple[str, int]:
    """Creation order: names end in their start time, then -2, -3 within the same second."""
    base, _, number = path.stem.rpartition("-")
    if base and number.isdigit() and len(number) < 6:  # a counter, not the HHMMSS of the time
        return base, int(number)
    return path.stem, 1


def unread_list(scan: Path) -> Path:
    return scan.with_name(f"{scan.stem}-unread.txt")


def scans() -> list[ScanInfo]:
    """Every scan in the data folder, the latest first."""
    folder = config.scans_dir()
    paths = sorted(folder.glob("*.jsonl"), key=_order, reverse=True) if folder.is_dir() else []
    return [info(path) for path in paths]


def info(scan: Path) -> ScanInfo:
    about_file = scan.with_suffix(".json")
    about = json.loads(about_file.read_text(encoding="utf-8")) if about_file.is_file() else {}
    with scan.open(encoding="utf-8") as handle:
        findings = sum(1 for line in handle if line.strip())
    return ScanInfo(
        path=scan,
        folder=about.get("folder", ""),
        started_at=about.get("started_at", ""),
        files_read=about.get("files_read"),
        unread=about.get("unread"),
        findings=findings,
    )


@dataclass(frozen=True)
class Triage:
    """A triage about to run: what it reads, what goes to the model, where answers go."""

    run: Path
    everything: list[Candidate]     # the whole file
    candidates: list[Candidate]     # the first `limit` of it
    to_send: list[Candidate]        # those the prefilter keeps, or all of them


def start_triage(
    source: Path,
    provider: triage.Provider,
    *,
    include_dropped: bool = False,
    limit: int | None = None,
    concurrency: int = 1,
) -> Triage:
    """Pick what goes to the model and write the run's settings. Nothing is sent yet."""
    everything = list(read_jsonl(source))
    candidates = everything[:limit]
    # the prefilter decides here: triage itself never knows it exists
    to_send = [c for c in candidates if include_dropped or prefilter.decide(c.match).kept]
    started = datetime.now()
    prompt = prompts.CURRENT
    model = re.sub(r"[^\w.-]+", "-", provider.model)
    name = f"{source.stem}-{provider.name}-{model}-{prompt.version}-{started:%Y%m%d-%H%M%S}"
    run = _new_file(config.runs_dir(), name)
    write_run(
        run,
        Run(
            started_at=started.isoformat(timespec="seconds"),
            provider=provider.name,
            model=provider.model,
            prompt_version=prompt.version,
            source=str(source.resolve()),
            source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
            masked=provider.masked,
            include_dropped=include_dropped,
            limit=limit,
            concurrency=concurrency,
        ),
    )
    return Triage(run, everything, candidates, to_send)


def run_triage(
    started: Triage,
    provider: triage.Provider,
    *,
    concurrency: int = 1,
    on_verdict: Callable[[Verdict], None] = lambda verdict: None,
) -> None:
    """Send what `start_triage` picked, each answer saved as it comes."""

    def save(verdict: Verdict) -> None:
        append_verdict(started.run, verdict)
        on_verdict(verdict)

    triage.run(
        started.to_send, provider, prompts.CURRENT, concurrency=concurrency, on_verdict=save
    )


def latest_run(source: Path) -> tuple[Run, list[Verdict]] | None:
    """The newest triage run on `source`, or None if it was never triaged."""
    folder = config.runs_dir()
    if not folder.is_dir():
        return None
    wanted = str(source.resolve())
    # names end in their start time, so the newest sorts last within one source
    for path in sorted(folder.glob(f"{source.stem}-*.jsonl"), key=_order, reverse=True):
        run, verdicts = read_run(path)
        if run.source == wanted:
            return run, verdicts
    return None

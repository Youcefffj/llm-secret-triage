"""The data folder, as the CLI and the web UI both use it: what goes in, and finding it again.

  scans/<folder>-<time>.jsonl          the findings, raw values, labels as given
  scans/<folder>-<time>.json           what was scanned (which source), when, files read
  scans/<folder>-<time>-unread.txt     the files that could not be read, and why
  runs/<file>-<provider>-<model>-<prompt>-<time>.jsonl   a triage run on a scan or corpus
"""

import hashlib
import json
import re
import tempfile
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import config, pipeline, prefilter, prompts, registry, settle, triage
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
from .scanners import betterleaks
from .sources import archive as archive_source
from .sources import bitbucket as bitbucket_source
from .sources import confluence as confluence_source
from .sources import folder as folder_source
from .sources import git as git_source
from .sources import sharepoint as sharepoint_source
from .sources import smb as smb_source


@dataclass(frozen=True)
class ScanInfo:
    """A scan as listed: the findings file and what the scan was."""

    path: Path
    location: str           # what was scanned. empty for a file without its .json
    source_id: str          # the saved source it was, empty for a one-off scan
    source_name: str
    type: str               # folder, windows-share, archive
    started_at: str
    finished_at: str
    files_read: int | None
    unread: int | None
    findings: int


def scan(
    location: str | Path,
    *,
    kind: str = registry.FOLDER,
    source: registry.Source | None = None,
    login: tuple[str, str | None] | None = None,
    progress: Callable[[int], None] = lambda done: None,
) -> tuple[Path, pipeline.Scan]:
    """Scan `location` into the data folder. Returns the findings file and the scan.

    An SMB share logs in with `login`, or with the source's account and the
    password the keychain keeps for it.
    """
    started = datetime.now()
    if kind in registry.WITH_SECRET and login is None and source is not None:
        login = (source.username, registry.password(source))
    username, secret = login or ("", None)
    files = None
    if kind == registry.SMB:
        files = smb_source.walk(str(location), username, secret)
        place = smb_source.unc(str(location))
        default_stem = place.rstrip("\\").rsplit("\\", 1)[-1]
    elif kind == registry.CONFLUENCE:
        scope = source.scope if source else ""
        files = confluence_source.walk(str(location), username, secret, scope)
        place = str(location).strip().rstrip("/")
        default_stem = urllib.parse.urlparse(place).hostname or "confluence"
    elif kind == registry.SHAREPOINT:
        tenant = source.tenant if source else ""
        files = sharepoint_source.walk(str(location), tenant, username, secret)
        place = str(location).strip().rstrip("/")
        default_stem = place.rsplit("/", 1)[-1] or "sharepoint"
    elif kind in (registry.GIT, registry.BITBUCKET):
        place = str(location).strip()
        if kind == registry.GIT:
            repos = [bitbucket_source.Repository(git_source.label(place), place)]
        else:
            scope = source.scope if source else ""
            repos = bitbucket_source.repositories(place, username, secret, scope)
        found = _repositories(repos, username, secret, progress)
        default_stem = git_source.label(place).replace("/", "-")
    else:
        local = Path(location).expanduser()
        walk = archive_source.walk if kind == registry.ARCHIVE else folder_source.walk
        files = walk(local)
        place = str(local.resolve())
        default_stem = local.resolve().name
    if files is not None:
        found = pipeline.run(files, progress=progress)
    # timestamped, so a second scan never overwrites the labels of the first
    stem = re.sub(r"[^\w.-]+", "-", source.name if source else default_stem).strip("-")
    out = _new_file(config.scans_dir(), f"{stem or 'scan'}-{started:%Y%m%d-%H%M%S}")
    write_jsonl(out, found.candidates)
    about = {
        "location": place,
        "source_id": source.id if source else "",
        "source_name": source.name if source else "",
        "type": kind,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": datetime.now().isoformat(timespec="seconds"),
        "files_read": found.read,
        "unread": len(found.unread),
    }
    out.with_suffix(".json").write_text(json.dumps(about, indent=1), encoding="utf-8")
    if found.unread:
        # a password in one of these went unseen: the list says which ones to open by hand
        unread_list(out).write_text(
            "".join(
                f"{u.reason}\t{u.path}" + (f"\t{u.detail}" if u.detail else "") + "\n"
                for u in sorted(found.unread, key=lambda u: (u.reason, u.path))
            ),
            encoding="utf-8",
        )
    return out, found


def _repositories(
    repos: list[bitbucket_source.Repository],
    username: str,
    secret: str | None,
    progress: Callable[[int], None],
) -> pipeline.Scan:
    """Each repository cloned to a temporary folder, its history and documents read, deleted."""
    candidates, unread, read = [], [], 0
    for repo in repos:
        folder = Path(tempfile.mkdtemp(prefix="secret-triage-git-"))
        try:
            try:
                git_source.clone(repo.clone_url, username, secret, folder / "repo")
            except git_source.GitError as error:
                unread.append(pipeline.Unread(repo.label, pipeline.CANNOT_OPEN, error.detail))
                continue
            candidates += betterleaks.scan_git(folder / "repo", repo.label)
            documents = pipeline.run(git_source.documents(folder / "repo", repo.label), progress)
            candidates += documents.candidates
            read += documents.read
            unread += documents.unread
        finally:
            git_source.remove(folder)
    candidates.sort(key=lambda candidate: (candidate.path, candidate.line))
    return pipeline.Scan(candidates, read, unread)


def unread(scan_file: Path) -> list[pipeline.Unread]:
    """The files a scan could not read, as its list has them."""
    listed = unread_list(scan_file)
    if not listed.is_file():
        return []
    entries = []
    for line in listed.read_text(encoding="utf-8").splitlines():
        reason, _, rest = line.partition("\t")
        path, _, detail = rest.partition("\t")
        entries.append(pipeline.Unread(path, reason, detail))
    return entries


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


def info(scan_file: Path) -> ScanInfo:
    about_file = scan_file.with_suffix(".json")
    about = json.loads(about_file.read_text(encoding="utf-8")) if about_file.is_file() else {}
    with scan_file.open(encoding="utf-8") as handle:
        findings = sum(1 for line in handle if line.strip())
    return ScanInfo(
        path=scan_file,
        location=about.get("location") or about.get("folder", ""),
        source_id=about.get("source_id", ""),
        source_name=about.get("source_name", ""),
        type=about.get("type", registry.FOLDER),
        started_at=about.get("started_at", ""),
        finished_at=about.get("finished_at", ""),
        files_read=about.get("files_read"),
        unread=about.get("unread"),
        findings=findings,
    )


@dataclass(frozen=True)
class Triage:
    """A triage about to run: what it reads, what goes to the model, where answers go."""

    run: Path
    exposure: str                   # what the model is shown of each finding
    prompt: prompts.Prompt
    batch: int                      # findings a call
    everything: list[Candidate]     # the whole file
    candidates: list[Candidate]     # the first `limit` of it
    to_send: list[Candidate]        # one of each value the prefilter keeps (or all), not settled


def start_triage(
    source: Path,
    provider: triage.Provider,
    *,
    exposure: str,
    include_dropped: bool = False,
    limit: int | None = None,
    concurrency: int = 1,
    batch: int | None = None,
) -> Triage:
    """Pick what goes to the model and write the run's settings. Nothing is sent yet.

    `batch`: findings a call, by default the provider's (triage.default_batch).
    """
    if exposure not in prompts.EXPOSURES:
        raise ValueError(f"no exposure called {exposure!r}: {', '.join(prompts.EXPOSURES)}")
    batch = batch or triage.default_batch(provider)
    if batch < 1:
        raise ValueError(f"findings a call must be 1 or more, not {batch}")
    everything = list(read_jsonl(source))
    candidates = everything[:limit]
    house = registry.house_formats()
    # the prefilter and settle decide here: triage itself never knows they exist
    to_send, asked = [], set()
    for c in candidates:
        if not (include_dropped or prefilter.decide(c.match).kept):
            continue
        if settle.settle(c, house) is not None or c.match in asked:
            continue  # a value is asked once: its answer holds wherever it is (findings.current)
        asked.add(c.match)
        to_send.append(c)
    started = datetime.now()
    prompt = prompts.BATCHED if batch > 1 else prompts.CURRENT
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
            exposure=exposure,
            include_dropped=include_dropped,
            limit=limit,
            concurrency=concurrency,
            batch=batch,
        ),
    )
    return Triage(run, exposure, prompt, batch, everything, candidates, to_send)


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
        started.to_send,
        provider,
        started.prompt,
        exposure=started.exposure,
        found=started.everything,
        concurrency=concurrency,
        batch=started.batch,
        on_verdict=save,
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

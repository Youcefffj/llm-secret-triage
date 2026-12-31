"""Command-line entry point. Argument parsing and printing, nothing else."""

import argparse
import collections
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import (
    __version__,
    answers,
    config,
    creddata,
    doctor,
    govdocs,
    labeler,
    metrics,
    prefilter,
    prompts,
    registry,
    settle,
    synthetic,
    triage,
    vault,
    workspace,
)
from .models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate, Verdict, read_jsonl, write_jsonl
from .scanners import betterleaks


# runs when you type: secret-triage scan /Volumes/share
def _scan(args: argparse.Namespace) -> int:
    print(f"scanning {args.folder}...", file=sys.stderr)
    try:
        out, scan = workspace.scan(args.folder, progress=_progress)
    except betterleaks.BetterleaksError as error:
        print(f"\nerror: {error}", file=sys.stderr)
        return 1

    print(f"\r{scan.read} files read, {len(scan.unread)} not read", file=sys.stderr)
    house = registry.house_formats()
    dropped: collections.Counter[str] = collections.Counter()
    settled: collections.Counter[str] = collections.Counter()
    for candidate in scan.candidates:
        decision = prefilter.decide(candidate.match)
        known = settle.settle(candidate, house) if decision.kept else None
        if not decision.kept:
            dropped[decision.reason] += 1
        elif known is not None and known.verdict == LABEL_NOT_SECRET:
            dropped[f"house format {known.name}"] += 1
        elif known is not None:
            how = _SETTLED_BY[known.by] + (f" {known.name}" if known.name else "")
            settled[f"confirmed without a model ({how})"] += 1
        else:
            settled["for the model"] += 1
    print(f"{len(scan.candidates)} findings", file=sys.stderr)
    for how, count in sorted(settled.items(), key=lambda item: item[0] == "for the model"):
        print(f"  {count:>5}  {how}", file=sys.stderr)
    for reason, count in dropped.most_common():
        print(f"  {count:>5}  dropped ({reason})", file=sys.stderr)
    if scan.unread:
        print("not read", file=sys.stderr)
        reasons = collections.Counter(u.reason for u in scan.unread)
        for reason, count in reasons.most_common():
            print(f"  {count:>5}  {reason}", file=sys.stderr)
        print(f"  list: {workspace.unread_list(out)}", file=sys.stderr)
    # stdout gets the path alone, so this works: secret-triage review $(secret-triage scan X)
    print(out)
    return 0


_SETTLED_BY = {
    settle.FORMAT: "known format",
    settle.LABEL: "next to its label",
    settle.HOUSE: "house format",
}


def _progress(done: int) -> None:
    if done % 100 == 0:
        print(f"\r{done} files...", end="", file=sys.stderr, flush=True)


# runs when you type: secret-triage govdocs --zips 1 --seed 1
def _govdocs(args: argparse.Namespace) -> int:
    if not 1 <= args.zips <= govdocs.ZIPS:
        raise ValueError(f"--zips must be between 1 and {govdocs.ZIPS}, got {args.zips}")
    zips = []
    for index in range(args.zips):
        def show(done: int, total: int, index: int = index) -> None:
            share = f" ({done * 100 // total} %)" if total else ""
            print(f"\rzip {index:03d}: {done >> 20} MB{share}", end="", file=sys.stderr, flush=True)

        zips.append(govdocs.fetch(index, show))
    out = config.corpus_dir() / f"govdocs1-{args.zips}-{args.seed}"
    built = govdocs.build(zips, out, args.seed)
    print(
        f"\r{built.documents} documents, {built.planted} with a value planted: "
        f"{built.secrets} passwords and keys, {built.decoys} decoys",
        file=sys.stderr,
    )
    _next_steps(built.folder)
    return 0


# runs when you type: secret-triage creddata --files 300 --seed 1
def _creddata(args: argparse.Namespace) -> int:
    if args.files < 1:
        raise ValueError(f"--files must be at least 1, got {args.files}")
    print("building CredData with its own script, once (git, uv, a few GB for a while)...",
          file=sys.stderr)
    folder = creddata.fetch(jobs=args.jobs)
    out = config.corpus_dir() / f"creddata-{args.files}-{args.seed}"
    sampled = creddata.sample(folder, out, args.files, args.seed)
    print(
        f"{sampled.files} files: {sampled.secrets} credentials, {sampled.not_secrets} marked "
        f"not one, {sampled.undecided} undecided",
        file=sys.stderr,
    )
    _next_steps(sampled.folder)
    return 0


def _next_steps(folder: Path) -> None:
    print("next: scan it, triage the scan, score it", file=sys.stderr)
    print(f'  secret-triage scan "{folder / "files"}"', file=sys.stderr)
    print("  secret-triage triage <the scan file>", file=sys.stderr)
    print("  secret-triage score <the scan file>", file=sys.stderr)
    print(folder)


# runs when you type: secret-triage score <scan of a corpus>
def _score(args: argparse.Namespace) -> int:
    if not args.scan.is_file():
        raise ValueError(f"no such scan file: {args.scan}")
    root = workspace.info(args.scan).location
    key_file = args.answers or Path(root).parent / "answers.jsonl"
    if not key_file.is_file():
        raise ValueError(f"no answer key at {key_file}: pass --answers")
    key = answers.read_answers(key_file)
    candidates = list(read_jsonl(args.scan))
    latest = workspace.latest_run(args.scan)
    run, verdicts = latest or (None, [])
    house = registry.house_formats()
    result = answers.score(
        candidates, key, root, verdicts,
        include_dropped=bool(run and run.include_dropped), house=house,
    )
    asked = f"{run.model}, prompt {run.prompt_version}" if run else "no model asked yet"
    secrets = result.secrets
    print(f"{secrets} secrets in the key, {len(key) - secrets} other answers; "
          f"{result.candidates} findings; {asked}")
    # without a model, what reaches it counts as a secret: the row the model improves on
    alone = answers.score(candidates, key, root, house=house) if run else result
    rows = [
        ("scanner alone", result.scanner_precision, result.scanner_recall, result.found,
         result.candidates),
        ("+ prefilter, settle", alone.precision, alone.recall, alone.caught, alone.flagged),
    ]
    if run:
        rows.append(("+ the model", result.precision, result.recall, result.caught,
                     result.flagged))
    print(f"  {'':<22} precision  recall")
    for label, precision, recall, caught, flagged in rows:
        print(f"  {label:<22} {precision:9.3f} {recall:7.3f}"
              f"   ({caught} of {secrets} secrets, {flagged} flagged)")
    if result.unanswered:
        print(f"  {result.unanswered} findings with no answer yet: the run was cut short")
    print("flagged, by what decided: " + ", ".join(
        f"{by} {flagged} ({right} right)" for by, (flagged, right) in result.tiers.items()
    ))
    print(f"  {'kind':<22} {'label':<11} {'found':>6} {'flagged':>8} {'of':>5}")
    for kind in result.kinds:
        print(f"  {kind.kind:<22} {kind.label:<11} {kind.found:>6} {kind.flagged:>8} "
              f"{kind.answers:>5}")
    return 0


# runs when you type: secret-triage review data/scans/share-20261013-142501.jsonl
def _review(args: argparse.Namespace) -> int:
    if not args.scan.is_file():
        raise ValueError(f"no such scan file: {args.scan}")
    if args.audit_dropped < 0:
        raise ValueError(f"--audit-dropped must be 0 or more, got {args.audit_dropped}")
    try:
        labeler.review(args.scan, audit_dropped=args.audit_dropped)
    except KeyboardInterrupt:  # every answer is already saved, ctrl-c just stops
        print()

    candidates = list(read_jsonl(args.scan))
    labels = collections.Counter(candidate.label for candidate in candidates)
    left = len(labeler.queue(candidates, args.audit_dropped))
    print(
        f"\n{labels[LABEL_SECRET]} real, {labels[LABEL_NOT_SECRET]} not real, "
        f"{left} still to review"
    )
    to_fix = [candidate for candidate in candidates if candidate.label == LABEL_SECRET]
    if to_fix:
        print("to fix:")
        for candidate in to_fix:
            print(f"  {candidate.path}:{candidate.line}  ({candidate.rule})")
    # labelled candidates the prefilter drops: only an audit puts them in front of you
    audited = [c for c in candidates if c.label and not prefilter.decide(c.match).kept]
    if audited:
        missed = sum(candidate.label == LABEL_SECRET for candidate in audited)
        print(f"prefilter: {missed} real secret(s) among the {len(audited)} drops reviewed")
    return 0


_SHOWN = {
    prompts.CLEAR: "values shown as they are",
    prompts.VALUE: "values masked",
    prompts.ALL: "values, and anything shaped like one, masked",
}


def _chosen_model(args: argparse.Namespace) -> tuple[triage.Provider, str]:
    """The model asked and what it's shown: the options given, else what the app was set up with."""
    if args.provider is None:
        chosen = registry.settings()
        if chosen.provider == registry.NO_MODEL:
            raise ValueError("no model is set up: pass --provider, or pick one in the application")
        name, model = chosen.provider, args.model or chosen.model or None
        base_url = args.base_url or chosen.base_url or triage.default_base_url(name)
        exposure = args.exposure or registry.exposure(chosen)
    else:
        name, model = args.provider, args.model
        base_url = args.base_url or triage.default_base_url(name)
        exposure = args.exposure or triage.default_exposure(name)
    if args.api_key_env:
        key = os.environ.get(args.api_key_env)
        if not key:
            raise ValueError(f"{args.api_key_env} is empty or not set")
    else:
        try:
            key = registry.api_key(name, base_url)
        except vault.VaultError as error:
            raise ValueError(str(error)) from error
    return triage.provider(name, model, base_url, key), exposure


# runs when you type: secret-triage triage data/scans/share-20261013-142501.jsonl
def _triage(args: argparse.Namespace) -> int:
    if not args.file.is_file():
        raise ValueError(f"no such file: {args.file}")
    if args.limit is not None and args.limit < 1:
        raise ValueError(f"--limit must be at least 1, got {args.limit}")
    if args.concurrency < 1:
        raise ValueError(f"--concurrency must be at least 1, got {args.concurrency}")
    if args.batch is not None and args.batch < 1:
        raise ValueError(f"--batch must be at least 1, got {args.batch}")
    provider, exposure = _chosen_model(args)
    started = workspace.start_triage(
        args.file,
        provider,
        exposure=exposure,
        include_dropped=args.include_dropped,
        limit=args.limit,
        concurrency=args.concurrency,
        batch=args.batch,
    )
    where = "leaves this machine" if provider.hosted else "stays on this machine"
    per_call = f", {started.batch} a call" if started.batch > 1 else ""
    print(
        f"{len(started.candidates)} candidates, {len(started.to_send)} sent to {provider.model} "
        f"({provider.name}, prompt {started.prompt.version}{per_call}, {_SHOWN[exposure]}, "
        f"{where})",
        file=sys.stderr,
    )
    verdicts: list[Verdict] = []

    def show(verdict: Verdict) -> None:
        verdicts.append(verdict)
        print(f"\r{len(verdicts)}/{len(started.to_send)}", end="", file=sys.stderr, flush=True)

    status = 0
    try:
        workspace.run_triage(started, provider, concurrency=args.concurrency, on_verdict=show)
    except triage.RunAborted as error:
        print(f"\nstopped: {error}", file=sys.stderr)
        status = 1
    except KeyboardInterrupt:
        print("\nstopped, the answers so far are saved", file=sys.stderr)
    _print_run(
        started.everything, started.candidates, verdicts, args.include_dropped
    )
    print(started.run)
    return status


def _print_run(
    everything: Sequence[Candidate],
    candidates: Sequence[Candidate],
    verdicts: Sequence[Verdict],
    include_dropped: bool,
) -> None:
    timing = metrics.timing(verdicts)
    unusable = sum(verdict.replied and verdict.verdict is None for verdict in verdicts)
    print(
        f"\r{timing.replied} answered ({unusable} unusable), "
        f"{timing.calls - timing.replied} calls failed",
        file=sys.stderr,
    )
    print(
        f"  {timing.tokens_in} tokens in, {timing.tokens_out} out, "
        f"{_duration(timing.wall_seconds)}, {timing.tokens_per_second:.1f} tok/s",
        file=sys.stderr,
    )
    print(
        f"  latency p50 {timing.latency_p50:.1f}s, p95 {timing.latency_p95:.1f}s, "
        f"on the last {timing.tail} answers",
        file=sys.stderr,
    )
    if timing.cost_usd is not None:
        print(f"  ${timing.cost_usd:.4f} at API prices", file=sys.stderr)
    if len(candidates) < len(everything) and verdicts:
        # a smoke run: what the whole file would take at the same pace. Asked once a value,
        # and never what the prefilter drops or what settles without a model
        house = registry.house_formats()
        whole = len({
            c.match for c in everything
            if (include_dropped or prefilter.decide(c.match).kept) and not settle.settle(c, house)
        })
        estimate = timing.wall_seconds * whole / len(verdicts)
        print(f"  the whole file: {whole} to send, about {_duration(estimate)}", file=sys.stderr)
    if any(candidate.label is not None for candidate in candidates):
        after = metrics.with_triage(
            candidates, verdicts, include_dropped=include_dropped, house=registry.house_formats()
        )
        rows = [
            ("scanner alone", metrics.scanner_alone(candidates)),
            ("+ prefilter + model", after),
        ]
        print("                          precision  recall     f1", file=sys.stderr)
        for label, scores in rows:
            print(
                f"  {label:<22} {scores.precision:10.3f} {scores.recall:7.3f} {scores.f1:6.3f}",
                file=sys.stderr,
            )


def _duration(seconds: float) -> str:
    minutes, seconds = divmod(round(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h{minutes:02d}m"
    return f"{minutes}m{seconds:02d}s" if minutes else f"{seconds}s"


# runs when you type: secret-triage corpus --seed 42 --count 400
def _corpus(args: argparse.Namespace) -> int:
    candidates = synthetic.generate(seed=args.seed, count=args.count)
    # no --out given? build the name from the seed and count
    name = f"synthetic-{args.seed}-{args.count}.jsonl"
    out = args.out or config.private(config.corpus_dir()) / name
    written = write_jsonl(out, candidates)

    # just for the summary below, nothing depends on it
    labels = collections.Counter(c.label for c in candidates)
    difficulties = collections.Counter(
        c.difficulty for c in candidates if c.label != LABEL_SECRET
    )
    secrets = labels[LABEL_SECRET]
    # summary goes to stderr: it's for you, not for whatever pipes the output
    print(f"{written} candidates, seed {args.seed}", file=sys.stderr)
    print(f"  secret      {secrets:>5}  ({secrets / written:.1%})", file=sys.stderr)
    false_positives = written - secrets
    print(f"  not_secret  {false_positives:>5}  ({false_positives / written:.1%})", file=sys.stderr)
    for difficulty in ("hard", "medium", "easy"):
        share = difficulties[difficulty] / false_positives
        print(
            f"    {difficulty:<9} {difficulties[difficulty]:>5}  ({share:.1%} of false positives)",
            file=sys.stderr,
        )
    # stdout gets the path and nothing else, so this works:
    # OUT=$(secret-triage corpus --seed 42)
    print(out)
    return 0


# runs when you type: secret-triage prefilter-sweep --seeds 20
def _prefilter_sweep(args: argparse.Namespace) -> int:
    if args.seeds < 1:
        raise ValueError(f"--seeds must be at least 1, got {args.seeds}")
    # seeds 0..N-1 pooled into one corpus, so the numbers aren't one seed's luck
    corpus = [
        candidate
        for seed in range(args.seeds)
        for candidate in synthetic.generate(seed=seed, count=args.count)
    ]
    # 0.00 to 5.00 in quarter-bit steps, plus the default. i / 4 keeps every step exact
    default = prefilter.DEFAULT_MIN_ENTROPY
    thresholds = sorted({i / 4 for i in range(21)} | {default})
    points = metrics.sweep(corpus, thresholds)

    first = points[0]
    print(
        f"{len(corpus)} candidates over {args.seeds} seeds: "
        f"{first.secrets} secrets, {first.false_positives} false positives"
    )
    print()
    print("  floor  recall  secrets lost  fp dropped  entropy only")
    for point in points:
        marker = "   <- default" if point.min_entropy == default else ""
        print(
            f"  {point.min_entropy:5.2f}  {point.recall:6.3f}  {point.secrets_dropped:12}"
            f"  {point.fp_drop_rate:10.1%}  {point.entropy_only:12}{marker}"
        )
    print()

    # recall only ever goes down as the floor rises, so the last safe row is the ceiling
    safe = [point.min_entropy for point in points if point.secrets_dropped == 0]
    if safe:
        print(f"highest floor that keeps every secret: {max(safe):.2f}")
    else:
        print("no floor keeps every secret: a kill rule drops real ones")
    lowest = metrics.lowest_secret_entropy(corpus)
    if lowest is not None:
        print(f"lowest entropy among secrets without a vendor prefix: {lowest:.2f} bits/char")
    print()

    print(f"at the default floor ({default:.2f}):")
    print("  rule                  first match  only rule")
    for row in metrics.contributions(corpus, default):
        print(f"  {row.rule:<20}  {row.first_match:11}  {row.only_rule:9}")
    print()
    print("  false positives dropped")
    for row in metrics.drops_by_difficulty(corpus, default):
        share = row.dropped / row.total
        print(f"  {row.difficulty:<8} {row.dropped:5} / {row.total:<5} {share:7.1%}")
    return 0


# runs when you type: secret-triage setup
def _setup(args: argparse.Namespace) -> int:
    print(f"fetching betterleaks {doctor.BETTERLEAKS_VERSION} for {'/'.join(doctor.target())}...")
    try:
        installed = doctor.install_betterleaks()
    except doctor.SetupError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"checked against its pinned SHA-256, installed: {installed}")
    return _doctor(args)


# runs when you type: secret-triage doctor
def _doctor(args: argparse.Namespace) -> int:
    found = doctor.checks(args.base_url)
    for check in found:
        mark = "ok " if check.ok else ("!! " if check.required else "-- ")
        print(f"{mark} {check.name:<13} {check.detail}")
        if not check.ok:
            print(f"    {'':<13} {check.fix}")
    missing = [check.name for check in found if check.required and not check.ok]
    if missing:
        print(f"\nnot ready: {', '.join(missing)}")
        return 1
    print(f"\nready. data folder: {config.data_dir()}")
    return 0


# runs when you type: secret-triage ui
def _ui(args: argparse.Namespace) -> int:
    from .ui import server  # the web UI is only loaded when asked for

    server.serve(port=args.port, open_browser=not args.no_browser)
    return 0


# every `secret-triage ...` call lands here first
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secret-triage",
        description="Find the passwords and keys lying in a folder, and sort out the real ones.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    # one subcommand per job, more land in later phases
    subcommands = parser.add_subparsers(dest="command", required=True)

    corpus = subcommands.add_parser(
        "corpus",
        help="generate a labelled synthetic corpus, reproducibly, from a seed",
    )
    corpus.add_argument("--seed", type=int, required=True, help="seed the corpus is derived from")
    corpus.add_argument("--count", type=int, default=400, help="how many candidates (default: 400)")
    corpus.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output path (default: the data folder's corpus/synthetic-<seed>-<count>.jsonl)",
    )
    # remember which function runs this subcommand
    corpus.set_defaults(handler=_corpus)

    govdocs_command = subcommands.add_parser(
        "govdocs",
        help="build a share of real GovDocs1 documents, made-up passwords and decoys planted "
        "in some, and its answer key (downloads 490 MB a zip, once)",
    )
    govdocs_command.add_argument(
        "--zips", type=int, default=1, help="how many of its thousand-document zips (default: 1)"
    )
    govdocs_command.add_argument(
        "--seed", type=int, default=1, help="seed of what is planted where (default: 1)"
    )
    govdocs_command.set_defaults(handler=_govdocs)

    creddata_command = subcommands.add_parser(
        "creddata",
        help="build Samsung's CredData with its own script (git and uv needed, once), then a "
        "share of a sample of its files and their answer key",
    )
    creddata_command.add_argument(
        "--files", type=int, default=300, help="how many of its files (default: 300)"
    )
    creddata_command.add_argument(
        "--seed", type=int, default=1, help="seed of the sample (default: 1)"
    )
    creddata_command.add_argument(
        "--jobs", type=int, default=4, help="repositories fetched at once (default: 4)"
    )
    creddata_command.set_defaults(handler=_creddata)

    score_command = subcommands.add_parser(
        "score",
        help="score a scan of a corpus, and its latest triage, against the corpus's answer key",
    )
    score_command.add_argument("scan", type=Path, help="scan file of a corpus's files/ folder")
    score_command.add_argument(
        "--answers", type=Path, help="answer key (default: answers.jsonl next to files/)"
    )
    score_command.set_defaults(handler=_score)

    scan = subcommands.add_parser(
        "scan",
        help="read every file of a folder (a mounted share, a synced library, .zip included) "
        "and save the passwords and keys found",
    )
    scan.add_argument("folder", type=Path, help="folder to scan")
    scan.set_defaults(handler=_scan)

    review = subcommands.add_parser(
        "review",
        help="go through a scan's findings one by one and say which are real secrets",
    )
    review.add_argument("scan", type=Path, help="scan file written by `secret-triage scan`")
    review.add_argument(
        "--audit-dropped",
        type=int,
        default=0,
        help="mix in this many findings the prefilter dropped, to check it drops no real "
        "secret (default: 0)",
    )
    review.set_defaults(handler=_review)

    triage_command = subcommands.add_parser(
        "triage",
        help="ask a model, finding by finding, whether it is a real secret",
    )
    triage_command.add_argument("file", type=Path, help="a scan file, or a labelled corpus")
    triage_command.add_argument(
        "--provider",
        choices=list(triage.PROVIDERS),
        help="local: a model server on this machine. openai-compatible: any API speaking the "
        "OpenAI chat API (OpenAI, Mistral, Gemini, OpenRouter, a company gateway...). "
        "anthropic: Anthropic's API. claude-code, codex: that subscription's CLI "
        "(default: the model chosen in the application)",
    )
    triage_command.add_argument(
        "--model",
        help="the model, named as the provider names it (default: "
        + ", ".join(
            f"{name} {model or 'its own'}" for name, model in config.DEFAULT_MODELS.items()
        )
        + ")",
    )
    triage_command.add_argument(
        "--base-url",
        help=f"where the API or the local server answers (default: {config.LOCAL_BASE_URL} "
        f"for local, {config.ANTHROPIC_BASE_URL} for anthropic)",
    )
    triage_command.add_argument(
        "--api-key-env",
        metavar="NAME",
        help="the environment variable holding the API key (default: the key saved in the "
        "application, from the system keychain)",
    )
    triage_command.add_argument(
        "--exposure",
        choices=list(prompts.EXPOSURES),
        help="what the model is shown. clear: the value and the text around it as they are. "
        "value: the value masked. all: the value, the file's other values, e-mails and "
        "anything shaped like a password masked (default: clear for local, all for the others)",
    )
    triage_command.add_argument(
        "--limit", type=int, help="only the first N candidates: a smoke run before the real one"
    )
    triage_command.add_argument(
        "--include-dropped", action="store_true", help="send the prefilter's drops to the model too"
    )
    triage_command.add_argument(
        "--concurrency", type=int, default=1, help="calls in flight at once (default: 1)"
    )
    triage_command.add_argument(
        "--batch",
        type=int,
        metavar="N",
        help=f"findings a call (default: 1 on this machine, {triage.HOSTED_BATCH} elsewhere)",
    )
    triage_command.set_defaults(handler=_triage)

    prefilter_sweep = subcommands.add_parser(
        "prefilter-sweep",
        help="measure the prefilter's recall and drop rate across entropy floors",
    )
    prefilter_sweep.add_argument(
        "--seeds", type=int, default=20, help="corpora to pool, seeds 0..N-1 (default: 20)"
    )
    prefilter_sweep.add_argument(
        "--count", type=int, default=400, help="candidates per corpus (default: 400)"
    )
    prefilter_sweep.set_defaults(handler=_prefilter_sweep)

    setup = subcommands.add_parser(
        "setup", help="fetch betterleaks for this system, then check everything else"
    )
    setup.add_argument("--base-url", default=config.LOCAL_BASE_URL, help=argparse.SUPPRESS)
    setup.set_defaults(handler=_setup)

    check = subcommands.add_parser(
        "doctor", help="check this machine has what the tool needs, and say what to fix"
    )
    check.add_argument(
        "--base-url",
        default=config.LOCAL_BASE_URL,
        help=f"the local model server to check (default: {config.LOCAL_BASE_URL})",
    )
    check.set_defaults(handler=_doctor)

    ui = subcommands.add_parser(
        "ui", help="open the web interface, served on this machine only (127.0.0.1)"
    )
    ui.add_argument("--port", type=int, default=0, help="port to listen on (default: a free one)")
    ui.add_argument(
        "--no-browser", action="store_true", help="print the address instead of opening it"
    )
    ui.set_defaults(handler=_ui)

    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except ValueError as error:
        # a bad --count or --seeds lands here: clean `error: ...` line, not a traceback
        parser.error(str(error))

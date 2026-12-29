"""Samsung's CredData: credentials marked up by hand in 297 open-source repositories.

Its own script builds it (https://github.com/Samsung/CredData, Apache-2.0): it
fetches each repository at the commit the markup was made on, keeps the files the
markup names, and replaces every real credential with a made-up one of the same
shape. This module runs that script once, at a pinned commit, with git and uv.
Then a share is made of a sample of its files, and their markup becomes the answer
key: T a secret, F not one, X undecided.
"""

import csv
import json
import random
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from . import config
from .answers import UNDECIDED, Answer, write_answers
from .models import LABEL_NOT_SECRET, LABEL_SECRET

REPOSITORY = "https://github.com/Samsung/CredData"
COMMIT = "0d706cdf264799479729cedc66d21dd80321e912"  # 2026-12-22
# what its download_data.py imports beyond the standard library
_SCRIPT_NEEDS = ("pybase62==1.0.0",)
_LABELS = {"T": LABEL_SECRET, "F": LABEL_NOT_SECRET, "X": UNDECIDED}
# its categories, often several at once (Key:Password:CMD Password), in a few families:
# the first that a category names
_FAMILIES = (
    (("Password",), "password"),
    (("Private Key",), "private key"),
    (("UUID",), "uuid"),
    (("Nonce", "Salt", "OTP"), "nonce, salt"),
    (("URL Credentials", "Authorization"), "in a URL or a header"),
)
_BUILT = ".built"  # written once the script went through: the checkout is ready


def fetch(jobs: int = 4, run: Callable[..., object] = subprocess.run) -> Path:
    """CredData's checkout with its data/ built, in the cache. Done once."""
    folder = config.corpus_cache() / "CredData"
    if (folder / _BUILT).is_file():
        return folder
    uv, git = shutil.which("uv"), shutil.which("git")
    if not (uv and git):
        raise ValueError("CredData is built by its own script, with git and uv: install them first")
    if not (folder / "download_data.py").is_file():
        shutil.rmtree(folder, ignore_errors=True)
        config.private(folder)
        for step in (
            ["init", "--quiet"],
            ["remote", "add", "origin", REPOSITORY],
            ["fetch", "--quiet", "--depth", "1", "origin", COMMIT],
            ["-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD"],
        ):
            run([git, *step], cwd=folder, check=True)
    needs = [part for need in _SCRIPT_NEEDS for part in ("--with", need)]
    run(
        [uv, "run", "--no-project", *needs, "python", "download_data.py",
         "--data_dir", "data", "--jobs", str(jobs), "--clean_data"],
        cwd=folder,
        check=True,
    )
    shutil.rmtree(folder / "tmp", ignore_errors=True)  # the repositories it fetched: GBs
    (folder / _BUILT).write_text(COMMIT + "\n", encoding="utf-8")
    return folder


def answers(folder: Path) -> list[Answer]:
    """The markup of every file of the checkout's data/, as an answer key."""
    lines: dict[str, list[str]] = {}

    def line(path: str, number: int) -> str:
        if path not in lines:
            # read as the script read it to obfuscate: \n line ends, the first being 1
            raw = (folder / "data" / path).read_bytes().decode("utf-8", "replace")
            lines[path] = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        found = lines[path]
        return found[number - 1] if 0 < number <= len(found) else ""

    key = []
    for meta in sorted((folder / "meta").glob("*.csv")):
        with meta.open(encoding="utf-8", newline="") as rows:
            for row in csv.DictReader(rows):
                path = str(PurePosixPath(row["FilePath"]).relative_to("data"))
                start, end = int(row["LineStart"]), int(row["LineEnd"])
                value = ""
                left, right = _number(row["ValueStart"]), _number(row["ValueEnd"])
                if start == end and 0 <= left < right:
                    value = line(path, start)[left:right]
                key.append(Answer(path, _LABELS[row["GroundTruth"]], family(row["Category"]),
                                  value, start, end))
    return key


def family(category: str) -> str:
    """CredData's category, as one of a few families: password, uuid, key, token, secret..."""
    for names, name in _FAMILIES:
        if any(part in category for part in names):
            return name
    return "key, token, secret"


def _number(text: str) -> int:
    return int(text) if text.strip() else -1


@dataclass(frozen=True)
class Sampled:
    folder: Path        # the share is its files/ folder, the key its answers.jsonl
    files: int
    secrets: int
    not_secrets: int
    undecided: int


def sample(folder: Path, out: Path, files: int, seed: int) -> Sampled:
    """`files` of CredData's files, drawn from `seed`, into `out`/files with their key."""
    if out.exists():
        raise ValueError(f"{out} exists already: remove it, or pick another seed")
    key = answers(folder)
    paths = sorted({answer.path for answer in key})
    chosen = set(random.Random(seed).sample(paths, min(files, len(paths))))
    try:
        for path in sorted(chosen):
            target = config.private(out) / "files" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(folder / "data" / path, target)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    kept = [answer for answer in key if answer.path in chosen]
    write_answers(out / "answers.jsonl", kept)
    manifest = {"corpus": f"CredData, {REPOSITORY}", "commit": COMMIT, "seed": seed,
                "files": len(chosen), "of": len(paths)}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    labels = [answer.label for answer in kept]
    return Sampled(out, len(chosen), labels.count(LABEL_SECRET), labels.count(LABEL_NOT_SECRET),
                   labels.count(UNDECIDED))

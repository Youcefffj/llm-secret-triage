"""GovDocs1 documents with made-up passwords planted in some: a share whose answers are known.

GovDocs1 (Digital Corpora) is about a million documents gathered from US government
web sites, free to redistribute: Word, Excel, PowerPoint, PDF, HTML, text, as people
wrote them. None is expected to hold a password. A share is built from some of its
thousand-file zips. Every document is copied as it is, except a few: their text
gets a made-up password written into it, or a decoy that only looks like one (a
contract number, a serial, a user name), and is saved again under the same number
as a .txt, .docx, .xlsx, .csv or .html. The answer key says which value is in
which file and what it is.

Everything is drawn from one random.Random(seed), and the zips are fixed files:
the same zips and seed build the same share, byte for byte.
"""

import csv
import hashlib
import html
import io
import json
import random
import re
import shutil
import string
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from xml.sax.saxutils import escape

from . import config, extract
from .answers import Answer, write_answers
from .models import LABEL_NOT_SECRET, LABEL_SECRET

ZIP_URL = "https://digitalcorpora.s3.amazonaws.com/corpora/files/govdocs1/zipfiles/{:03d}.zip"
ZIPS = 1000                     # 000.zip to 999.zip, about a thousand documents and 490 MB each

SECRET_SHARE = 0.10             # documents that get a password
DECOY_SHARE = 0.06              # documents that get a decoy and nothing else
# a document with less text to hide a value in is left as it is, and so is a longer one:
# rewritten one line a cell, it would outgrow what a scan reads
_MIN_TEXT, _MAX_TEXT = 200, 100_000
# what a value is planted in: documents people write, not images, PostScript or data dumps
_CARRIERS = frozenset({".pdf", ".html", ".txt", ".doc", ".ppt", ".xls", ".csv",
                       ".docx", ".xlsx", ".pptx"})
_FIXED_TIME = (1980, 1, 1, 0, 0, 0)  # the date a written .docx or .xlsx gives its parts


def fetch(index: int, progress: Callable[[int, int], None] = lambda done, total: None) -> Path:
    """GovDocs1's zip number `index`, downloaded once into the cache."""
    if not 0 <= index < ZIPS:
        raise ValueError(f"GovDocs1 has zips 0 to {ZIPS - 1}, not {index}")
    path = config.private(config.corpus_cache()) / f"govdocs1-{index:03d}.zip"
    if path.is_file():
        return path
    partial = path.with_name(path.name + ".part")
    with urllib.request.urlopen(ZIP_URL.format(index), timeout=60) as response:
        total = int(response.headers.get("Content-Length") or 0)
        done = 0
        with partial.open("wb") as out:
            while chunk := response.read(1 << 20):
                out.write(chunk)
                done += len(chunk)
                progress(done, total)
    if not zipfile.is_zipfile(partial):
        partial.unlink()
        raise ValueError(f"GovDocs1 zip {index:03d} came back as something else than a zip")
    partial.replace(path)
    return path


@dataclass(frozen=True)
class Built:
    folder: Path        # the share is its files/ folder, the key its answers.jsonl
    documents: int
    planted: int        # documents with a value written in
    secrets: int        # answers that are secrets
    decoys: int         # answers that only look like one


def build(zips: Sequence[Path], out: Path, seed: int) -> Built:
    """The share of `zips` into `out`/files, its key into `out`/answers.jsonl."""
    if out.exists():
        raise ValueError(f"{out} exists already: remove it, or pick another seed")
    rng = random.Random(seed)
    archives = {path: zipfile.ZipFile(path) for path in zips}
    try:
        members = sorted(
            ((path, info.filename) for path, archive in archives.items()
             for info in archive.infolist() if not info.is_dir()),
            key=lambda member: member[1],
        )
        rewritten, answers = _plant(rng, archives, members)
        files = config.private(out) / "files"
        for index, (path, name) in enumerate(members):
            written, data = rewritten.get(index) or (name, archives[path].read(name))
            target = files / _inside(written)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    finally:
        for archive in archives.values():
            archive.close()
    write_answers(out / "answers.jsonl", answers)
    manifest = {
        "corpus": "GovDocs1, https://digitalcorpora.org/corpora/files/",
        "zips": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in zips},
        "seed": seed,
        "documents": len(members),
        "planted": len(rewritten),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    secrets = sum(answer.label == LABEL_SECRET for answer in answers)
    return Built(out, len(members), len(rewritten), secrets, len(answers) - secrets)


def _plant(
    rng: random.Random,
    archives: dict[Path, zipfile.ZipFile],
    members: list[tuple[Path, str]],
) -> tuple[dict[int, tuple[str, bytes]], list[Answer]]:
    """The documents rewritten with a value in them, by member index, and the key."""
    order = list(range(len(members)))
    rng.shuffle(order)
    with_secret = round(len(members) * SECRET_SHARE)
    wanted = with_secret + round(len(members) * DECOY_SHARE)
    values = _Values(rng)
    rewritten: dict[int, tuple[str, bytes]] = {}
    answers: list[Answer] = []
    for index in order:
        if len(rewritten) == wanted:
            break
        path, name = members[index]
        if PurePosixPath(name).suffix.lower() not in _CARRIERS:
            continue
        try:
            text = _visible(name, extract.text(name, archives[path].read(name)))
        except Exception:  # noqa: BLE001 - a document that doesn't open stays as it is
            continue
        if not _MIN_TEXT <= len(text) <= _MAX_TEXT:
            continue
        plants = _plants(rng, values, secret=len(rewritten) < with_secret)
        suffix = _suffix(rng, plants)
        written = str(PurePosixPath(name).with_suffix(suffix))
        rewritten[index] = (written, _write(suffix, _insert(rng, text, plants), plants))
        answers += [
            Answer(_inside(written), label, kind, value)
            for plant in plants
            for value, label, kind in plant.values
        ]
    return rewritten, answers


def _inside(name: str) -> str:
    """A zip member's name as a path under files/, never above it."""
    path = PurePosixPath(name)
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"a zip member outside its folder: {name!r}")
    return str(path)


# characters XML can't hold: a PDF's text sometimes carries them
_XML_UNSAFE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
_HIDDEN = re.compile(r"<(script|style)\b.*?</\1\s*>|<!--.*?-->", re.S | re.I)
_TAG = re.compile(r"<[^>]+>")


def _visible(name: str, text: str) -> str:
    """The text a reader sees: a web page without its tags, nothing XML can't hold."""
    if PurePosixPath(name).suffix.lower() in (".html", ".htm"):
        text = html.unescape(_TAG.sub(" ", _HIDDEN.sub(" ", text)))
    return _XML_UNSAFE.sub("", text).strip()


# ---------- the values: made-up passwords, keys of a known shape, decoys

_WORDS = (
    "Summer", "Winter", "Spring", "Autumn", "Soleil", "Printemps", "Monday", "October",
    "Chicago", "Denver", "Marseille", "Lyon", "Toulouse", "Phoenix", "Eagles", "Patriots",
    "Charlie", "Buster", "Bella", "Daisy", "Oliver", "Mustang", "Dragon", "Welcome",
    "Bienvenue", "Password", "Secret", "Admin", "Office", "Bureau", "Liberty", "Freedom",
    "Sunshine", "Maple", "Ocean", "Tiger", "Falcon", "Thunder", "Rocket", "Jordan",
)
_LEET = str.maketrans({"a": "@", "o": "0", "e": "3", "i": "1"})
_SYMBOLS = "!@#$%&*?"
_ALNUM = string.ascii_letters + string.digits
_USERS = ("jsmith", "admin", "svc_backup", "mdupont", "kbrown", "ops", "scanner", "lgarcia")
_SYSTEMS = ("VPN", "payroll portal", "SharePoint site", "router", "SQL server", "time sheets",
            "grants database", "FTP server", "file server", "HR portal", "printer admin page")
_SYSTEMS_FR = ("VPN", "portail RH", "routeur", "serveur SQL", "intranet", "serveur de fichiers",
               "logiciel de paie", "NAS")
_HOSTS = ("files.agency.example", "ftp.region.example", "db01.office.example", "intranet.example")
# where a decoy goes, and what is written before it
_DECOYS = {
    "contract": "Contract No. ", "docket": "Docket ID ", "serial": "Serial number: ",
    "version": "Release ", "username": "User name: ", "ticket": "See ticket ",
    "invoice": "Invoice ", "part": "Part no. ",
}


class _Values:
    """Every value drawn once: a value twice in the key would match the wrong answer."""

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.used: set[str] = set()

    def _unique(self, draw: Callable[[], str]) -> str:
        while (value := draw()) in self.used:
            pass
        self.used.add(value)
        return value

    def _digits(self, count: int) -> str:
        return "".join(self.rng.choice(string.digits) for _ in range(count))

    def _letters(self, count: int) -> str:
        return "".join(self.rng.choice(string.ascii_uppercase) for _ in range(count))

    def password(self) -> str:
        """A password as people make them: mostly a word and a year, sometimes random."""
        rng = self.rng

        def human() -> str:
            while True:
                word = rng.choice(_WORDS)
                if rng.random() < 0.25:
                    word = word.translate(_LEET)
                tail = rng.choice((str(rng.randint(2000, 2026)), str(rng.randint(1, 999)), ""))
                symbol = rng.choice(_SYMBOLS) if not tail or rng.random() < 0.7 else ""
                if len(value := word + tail + symbol) >= 8:
                    return value

        def machine() -> str:
            alphabet = _ALNUM + _SYMBOLS
            return "".join(rng.choice(alphabet) for _ in range(rng.randint(10, 16)))

        def passphrase() -> str:
            words = (rng.choice(_WORDS).lower() for _ in range(3))
            return rng.choice("-.").join(words) + str(rng.randint(1, 99))

        return self._unique(rng.choices((human, machine, passphrase), (6, 3, 1))[0])

    def key(self) -> str:
        """A token in a provider's own format, made up: what the scanner's key rules know."""
        rng = self.rng
        if rng.random() < 0.5:
            return self._unique(lambda: "ghp_" + "".join(rng.choice(_ALNUM) for _ in range(36)))
        return self._unique(
            lambda: f"xoxb-{self._digits(12)}-{self._digits(13)}-"
            + "".join(rng.choice(_ALNUM) for _ in range(24))
        )

    def decoy(self, kind: str) -> str:
        """A value shaped like a password that isn't one."""
        rng = self.rng
        draws = {
            "contract": lambda: f"GS-{self._digits(2)}F-{self._digits(4)}{self._letters(1)}",
            "docket": lambda: f"EPA-HQ-OAR-{rng.randint(2000, 2009)}-{self._digits(4)}",
            "serial": lambda: f"CN{self._letters(1)}{self._digits(1)}{self._letters(2)}"
            f"{self._digits(3)}{self._letters(1)}",
            "version": lambda: f"v{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 9)}"
            f"-rc{rng.randint(1, 5)}",
            "username": lambda: f"{rng.choice(_USERS)}{rng.randint(1990, 2026)}",
            "ticket": lambda: f"INC{self._digits(7)}",
            "invoice": lambda: f"INV-{rng.randint(2005, 2026)}-{self._digits(5)}",
            "part": lambda: f"{self._digits(1)}{self._letters(1)}-{self._letters(1)}"
            f"{self._digits(4)}-{self._digits(1)}",
        }
        return self._unique(draws[kind])


@dataclass(frozen=True)
class _Plant:
    lines: tuple[str, ...]                      # what is written into the text
    values: tuple[tuple[str, str, str], ...]    # (value, label, kind), for the key
    table: tuple[tuple[str, ...], ...] = ()     # its rows, when it's a table


def _plants(rng: random.Random, values: _Values, *, secret: bool) -> list[_Plant]:
    plants = [_secret(rng, values)] if secret else []
    if not secret or rng.random() < 0.3:  # a decoy alone, or next to a password
        plants.append(_decoy(rng, values))
    rng.shuffle(plants)
    return plants


def _secret(rng: random.Random, values: _Values) -> _Plant:
    kind = rng.choices(
        ("label", "label-fr", "sentence", "sentence-fr", "login", "wifi", "url", "next-line",
         "table", "key"),
        (3, 2, 2, 1, 2, 1, 1, 1, 2, 1),
    )[0]
    if kind == "key":
        key = values.key()
        return _Plant((f"API token for the reporting job: {key}",), ((key, LABEL_SECRET, kind),))
    if kind == "table":
        rows = [(rng.choice(_SYSTEMS), rng.choice(_USERS), values.password())
                for _ in range(rng.randint(1, 3))]
        header = rng.choice((("System", "Login", "Password"),
                             ("Système", "Identifiant", "Mot de passe")))
        table = (header, *rows)
        return _Plant(
            tuple(" | ".join(row) for row in table),
            tuple((row[2], LABEL_SECRET, kind) for row in rows),
            table,
        )
    password, user = values.password(), rng.choice(_USERS)
    system = rng.choice(_SYSTEMS)
    lines = {
        "label": (rng.choice(("Password: ", "password = ", "PWD: ", "Passwd: ")) + password,),
        "label-fr": (rng.choice(("Mot de passe : ", "MDP : ", "mot de passe = ")) + password,),
        "sentence": (f"The temporary password for the {system} is {password}, "
                     "please change it at first login.",),
        "sentence-fr": (f"Le mot de passe du {rng.choice(_SYSTEMS_FR)} est {password} "
                        "(à changer).",),
        "login": (f"{system}: {user} / {password}",),
        "wifi": (f"Guest Wi-Fi: Visitors-{rng.randint(1, 9)}, key {password}",),
        "url": (f"ftp://{user}:{password}@{rng.choice(_HOSTS)}/outgoing/",),
        "next-line": (f"Admin account for the {system}:", user, password),
    }
    return _Plant(lines[kind], ((password, LABEL_SECRET, kind),))


def _decoy(rng: random.Random, values: _Values) -> _Plant:
    kind = rng.choice(sorted(_DECOYS))
    value = values.decoy(kind)
    return _Plant((_DECOYS[kind] + value,), ((value, LABEL_NOT_SECRET, "decoy-" + kind),))


def _suffix(rng: random.Random, plants: Sequence[_Plant]) -> str:
    if any(plant.table for plant in plants):
        return rng.choice((".xlsx", ".csv"))
    return rng.choices((".txt", ".docx", ".html", ".xlsx"), (4, 4, 2, 1))[0]


def _insert(rng: random.Random, text: str, plants: Sequence[_Plant]) -> list[str]:
    """The document's lines, each plant's lines put in between two of them."""
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    for plant in plants:
        at = rng.randint(0, len(lines))
        lines[at:at] = plant.lines
    return lines


# ---------- the files: written the way an office suite would, as little as they need

def _write(suffix: str, lines: list[str], plants: Sequence[_Plant]) -> bytes:
    if suffix == ".docx":
        return _docx(lines)
    if suffix == ".xlsx":
        return _xlsx(_rows(lines, plants))
    if suffix == ".csv":
        out = io.StringIO()
        csv.writer(out, lineterminator="\r\n").writerows(_rows(lines, plants))
        return out.getvalue().encode("utf-8")
    if suffix == ".html":
        body = "".join(f"<p>{escape(line)}</p>\n" for line in lines)
        return f'<html><head><meta charset="utf-8"></head><body>\n{body}</body></html>\n'.encode()
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def _rows(lines: list[str], plants: Sequence[_Plant]) -> list[tuple[str, ...]]:
    """A sheet: a planted table as cells, every other line in the first column."""
    tables = {plant.lines[0]: plant.table for plant in plants if plant.table}
    inside = {line for plant in plants if plant.table for line in plant.lines[1:]}
    rows: list[tuple[str, ...]] = []
    for line in lines:
        if line in tables:
            rows += [(), *tables[line], ()]
        elif line not in inside:
            rows.append((line,))
    return rows


def _zip(parts: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts.items():
            archive.writestr(zipfile.ZipInfo(name, _FIXED_TIME), content)
    return out.getvalue()


_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
_PACKAGE = "http://schemas.openxmlformats.org/package/2006"
_RELATIONSHIPS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_OOXML = "application/vnd.openxmlformats-officedocument"
_DEFAULTS = (
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships'
    '+xml"/><Default Extension="xml" ContentType="application/xml"/>'
)


def _relationship(kind: str, target: str) -> str:
    return (
        f'{_HEAD}<Relationships xmlns="{_PACKAGE}/relationships"><Relationship Id="rId1" '
        f'Type="{_RELATIONSHIPS}/{kind}" Target="{target}"/></Relationships>'
    )


def _docx(lines: list[str]) -> bytes:
    word = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    paragraphs = "".join(
        f'<w:p><w:r><w:t xml:space="preserve">{escape(line)}</w:t></w:r></w:p>' for line in lines
    )
    return _zip({
        "[Content_Types].xml": f'{_HEAD}<Types xmlns="{_PACKAGE}/content-types">{_DEFAULTS}'
        f'<Override PartName="/word/document.xml" '
        f'ContentType="{_OOXML}.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": _relationship("officeDocument", "word/document.xml"),
        "word/document.xml": f'{_HEAD}<w:document xmlns:w="{word}"><w:body>{paragraphs}'
        "</w:body></w:document>",
    })


def _column(index: int) -> str:
    """A for 0, AB for 27: the letters of a column."""
    name = ""
    index += 1
    while index:
        index, rest = divmod(index - 1, 26)
        name = chr(ord("A") + rest) + name
    return name


def _xlsx(rows: list[tuple[str, ...]]) -> bytes:
    sheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    cells = "".join(
        f'<row r="{number}">'
        + "".join(
            f'<c r="{_column(column)}{number}" t="inlineStr"><is><t xml:space="preserve">'
            f"{escape(value)}</t></is></c>"
            for column, value in enumerate(row)
            if value
        )
        + "</row>"
        for number, row in enumerate(rows, start=1)
    )
    return _zip({
        "[Content_Types].xml": f'{_HEAD}<Types xmlns="{_PACKAGE}/content-types">{_DEFAULTS}'
        f'<Override PartName="/xl/workbook.xml" ContentType="{_OOXML}.spreadsheetml.sheet.main'
        f'+xml"/><Override PartName="/xl/worksheets/sheet1.xml" '
        f'ContentType="{_OOXML}.spreadsheetml.worksheet+xml"/></Types>',
        "_rels/.rels": _relationship("officeDocument", "xl/workbook.xml"),
        "xl/workbook.xml": f'{_HEAD}<workbook xmlns="{sheet}" xmlns:r="{_RELATIONSHIPS}">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": _relationship("worksheet", "worksheets/sheet1.xml"),
        "xl/worksheets/sheet1.xml": f'{_HEAD}<worksheet xmlns="{sheet}"><sheetData>{cells}'
        "</sheetData></worksheet>",
    })

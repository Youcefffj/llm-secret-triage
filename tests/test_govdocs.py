import io
import zipfile

import pytest

from secret_triage import answers, extract, govdocs
from secret_triage.models import LABEL_NOT_SECRET, LABEL_SECRET

PROSE = (
    "The regional office will publish the annual report on water quality in the spring.\n"
    "Comments may be sent to the program manager before the end of the review period.\n"
    "Field crews sampled forty sites along the river and its tributaries this year.\n"
)


def govdocs_zip(path, members):
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def documents(count=40):
    members = {f"000/{n:06d}.txt": f"Document {n}.\n{PROSE}" for n in range(count)}
    members["000/000900.jpg"] = b"\xff\xd8\xff\x00" + bytes(300)  # never a carrier
    members["000/000901.html"] = f"<html><body><p>{PROSE}</p></body></html>"
    return members


def test_a_share_is_the_documents_with_values_planted_and_its_key(tmp_path, data_folder):
    source = govdocs_zip(tmp_path / "000.zip", documents())
    built = govdocs.build([source], tmp_path / "share", seed=7)
    assert (built.documents, built.planted) == (42, round(42 * 0.10) + round(42 * 0.06))
    key = answers.read_answers(tmp_path / "share" / "answers.jsonl")
    assert {answer.label for answer in key} == {LABEL_SECRET, LABEL_NOT_SECRET}
    assert len({answer.value for answer in key}) == len(key)  # every value once
    files = tmp_path / "share" / "files"
    for answer in key:  # each value is where the key says, as the scan will read it
        assert answer.value in extract.text(answer.path, (files / answer.path).read_bytes())
    planted = {answer.path.rsplit(".", 1)[0] for answer in key}
    with zipfile.ZipFile(source) as archive:
        for name in archive.namelist():
            if name.rsplit(".", 1)[0] not in planted:  # the others are copied as they are
                assert (files / name).read_bytes() == archive.read(name)
    assert (files / "000" / "000900.jpg").is_file()


def test_the_same_seed_builds_the_same_share_byte_for_byte(tmp_path, data_folder):
    source = govdocs_zip(tmp_path / "000.zip", documents())
    first = govdocs.build([source], tmp_path / "one", seed=3)
    second = govdocs.build([source], tmp_path / "two", seed=3)
    other = govdocs.build([source], tmp_path / "three", seed=4)

    def contents(built):
        return {str(p.relative_to(built.folder)): p.read_bytes()
                for p in sorted(built.folder.rglob("*")) if p.is_file()}

    assert contents(first) == contents(second)
    assert contents(first) != contents(other)


def test_written_documents_open_as_what_they_say_they_are(tmp_path, data_folder):
    source = govdocs_zip(tmp_path / "000.zip", documents(200))
    govdocs.build([source], tmp_path / "share", seed=1)
    written = {p.suffix for p in (tmp_path / "share" / "files").rglob("*")} - {".txt", ".jpg"}
    assert written >= {".docx", ".html"}
    for path in (tmp_path / "share" / "files").rglob("*.docx"):
        with zipfile.ZipFile(path) as archive:
            assert archive.testzip() is None
            assert "word/document.xml" in archive.namelist()


def test_a_member_outside_its_folder_or_a_share_already_there_is_refused(tmp_path, data_folder):
    with pytest.raises(ValueError, match="outside its folder"):
        govdocs.build([govdocs_zip(tmp_path / "bad.zip", {"../evil.txt": PROSE})],
                      tmp_path / "share", seed=1)
    assert not (tmp_path / "share").exists()
    (tmp_path / "taken").mkdir()
    with pytest.raises(ValueError, match="exists already"):
        govdocs.build([govdocs_zip(tmp_path / "ok.zip", documents())], tmp_path / "taken", seed=1)


class Response(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def test_a_zip_is_downloaded_once_into_the_cache(tmp_path, data_folder, monkeypatch):
    data = govdocs_zip(tmp_path / "000.zip", documents()).read_bytes()
    asked = []

    def urlopen(url, timeout):
        asked.append(url)
        return Response(data)

    monkeypatch.setattr(govdocs.urllib.request, "urlopen", urlopen)
    path = govdocs.fetch(0)
    assert govdocs.fetch(0) == path and path.read_bytes() == data
    assert asked == [govdocs.ZIP_URL.format(0)]

    monkeypatch.setattr(govdocs.urllib.request, "urlopen", lambda url, timeout: Response(b"<html>"))
    with pytest.raises(ValueError, match="something else than a zip"):
        govdocs.fetch(1)
    assert not list(path.parent.glob("govdocs1-001*"))
    with pytest.raises(ValueError, match="zips 0 to 999"):
        govdocs.fetch(1000)

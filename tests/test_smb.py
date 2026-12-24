import io

import pytest
from smbprotocol.exceptions import SMBOSError
from smbprotocol.header import NtStatus

from secret_triage import pipeline, registry, workspace
from secret_triage.models import read_jsonl
from secret_triage.sources import smb


@pytest.mark.parametrize(
    "written, expected",
    [
        (r"\\srv\compta", r"\\srv\compta"),
        (r"\\srv\compta\2024\\", r"\\srv\compta\2024"),
        ("smb://srv/compta/2024", r"\\srv\compta\2024"),
        ("SMB://srv.corp.local/IT", r"\\srv.corp.local\IT"),
    ],
)
def test_both_ways_of_writing_a_share_are_understood(written, expected):
    assert smb.unc(written) == expected


def test_a_server_without_a_share_is_not_an_address():
    with pytest.raises(ValueError, match="share address"):
        smb.unc(r"\\srv")


class Entry:
    def __init__(self, name, content=None):
        self.name, self.content = name, content

    def is_dir(self, follow_symlinks=True):
        return isinstance(self.content, dict)

    def is_file(self, follow_symlinks=True):
        return isinstance(self.content, bytes)

    def stat(self):
        return type("Stat", (), {"st_size": len(self.content)})()


@pytest.fixture
def share(monkeypatch):
    """A made-up share, served by a fake smbclient. Records who logged in."""
    tree = {
        "compta": {
            "acces.txt": b"password: Welcome1!",
            "rh": None,  # a folder this account may not list
            "2024": {"notes.txt": b"rien"},
        }
    }
    sessions = []

    def node(path):
        current = tree
        for part in path.lstrip("\\").split("\\")[1:]:
            current = current[part]
        return current

    def scandir(path):
        content = node(path)
        if content is None:
            raise SMBOSError(NtStatus.STATUS_ACCESS_DENIED, path)
        # a None entry is a folder: listing it is what fails
        return iter([Entry(name, {} if v is None else v) for name, v in content.items()])

    def register_session(server, username=None, password=None, connection_timeout=None):
        sessions.append((server, username, password))

    monkeypatch.setattr(smb.smbclient, "register_session", register_session)
    monkeypatch.setattr(smb.smbclient, "scandir", scandir)
    monkeypatch.setattr(smb.smbclient, "open_file", lambda path, mode: io.BytesIO(node(path)))
    return sessions


def test_a_share_is_walked_over_the_network_with_its_account(share):
    files = list(smb.walk("smb://srv/compta", "CORP\\audit", "s3cret"))
    assert share == [("srv", "CORP\\audit", "s3cret")]
    assert [f.path for f in files] == [
        r"\\srv\compta\2024\notes.txt",
        r"\\srv\compta\acces.txt",
        r"\\srv\compta\rh",
    ]
    with files[1].open() as handle:
        assert handle.read() == b"password: Welcome1!"
    # the folder this account may not list: it can't be opened, the scan says so
    with pytest.raises(OSError, match="ACCESS_DENIED"):
        files[2].open()


def test_a_check_says_why_a_share_does_not_answer(share, monkeypatch):
    assert smb.check(r"\\srv\compta", "audit", "x").ok
    assert smb.check(r"\\srv", "audit", "x").reason == "bad-address"
    assert smb.check(r"\\srv\compta\rh", "audit", "x").reason == "denied"

    def refuse(server, **kwargs):
        raise SMBOSError(NtStatus.STATUS_LOGON_FAILURE, server)

    monkeypatch.setattr(smb.smbclient, "register_session", refuse)
    assert smb.check(r"\\srv\compta", "audit", "wrong").reason == "smb-auth"

    def unreachable(server, **kwargs):
        raise ValueError(f"Failed to connect to '{server}:445'")

    monkeypatch.setattr(smb.smbclient, "register_session", unreachable)
    assert smb.check(r"\\srv\compta", "audit", "x").reason == "smb-unreachable"


def test_a_saved_share_keeps_its_password_in_the_keychain_only(
    share, keychain, data_folder, fake_betterleaks
):
    source = registry.add_source(
        "Compta", "smb", r"\\srv\compta", username="CORP\\audit", password="s3cret"
    )
    assert "s3cret" not in (data_folder / "sources.json").read_text()
    assert keychain.items == {("secret-triage", source.id): "s3cret"}

    registry.update_source(
        source.id, name="Compta", type="smb", location=r"\\srv\compta", username="CORP\\audit"
    )
    assert registry.password(registry.source(source.id)) == "s3cret"  # no new one given: kept

    out, scan = workspace.scan(source.location, kind="smb", source=source)
    assert share[-1] == ("srv", "CORP\\audit", "s3cret")
    assert [c.path for c in read_jsonl(out)] == [r"\\srv\compta\acces.txt"]
    assert [(u.path, u.reason) for u in scan.unread] == [(r"\\srv\compta\rh", pipeline.CANNOT_OPEN)]
    assert workspace.info(out).location == r"\\srv\compta"

    registry.remove_source(source.id)
    assert keychain.items == {}

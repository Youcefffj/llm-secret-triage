import json
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError

from secret_triage.ole import MAGIC

_SECTOR, _MINI, _CUTOFF = 512, 64, 4096
_END, _FREE, _FAT_SECTOR = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD


def _sectors(data: bytes) -> int:
    return -(-len(data) // _SECTOR)


def build_ole(streams: dict[str, bytes]) -> bytes:
    """A compound file holding `streams` at its root, the way Office 97-2003 lays one out:
    streams under 4 KB in the mini stream, the others in regular sectors."""
    mini = bytearray()
    minifat: list[int] = []
    mini_starts = {}
    for name, data in streams.items():
        if len(data) < _CUTOFF:
            count = -(-len(data) // _MINI)
            mini_starts[name] = len(minifat) if count else _END
            minifat += list(range(len(minifat) + 1, len(minifat) + count)) + [_END] * bool(count)
            mini += data.ljust(count * _MINI, b"\0")
    minifat_bytes = struct.pack(f"<{len(minifat)}I", *minifat)

    big = {name: data for name, data in streams.items() if len(data) >= _CUTOFF}
    directory_size = (1 + len(streams)) * 128
    chains = [directory_size, len(minifat_bytes), len(mini)] + [len(d) for d in big.values()]
    total = sum(-(-size // _SECTOR) for size in chains)
    fat_count = 1
    while fat_count * 128 < total + fat_count:
        fat_count += 1

    # sectors: the FAT first, then each chain end to end
    fat = [_FAT_SECTOR] * fat_count
    starts = []
    for size in chains:
        count = -(-size // _SECTOR)
        starts.append(len(fat) if count else _END)
        fat += list(range(len(fat) + 1, len(fat) + count)) + [_END] * bool(count)
    fat += [_FREE] * (fat_count * 128 - len(fat))
    directory_start, minifat_start, mini_start, *big_starts = starts

    def entry(name, kind, start, size, child=_FREE, right=_FREE):
        raw = name.encode("utf-16-le") + b"\0\0"
        return (
            raw.ljust(64, b"\0")
            + struct.pack("<HBB3I", len(raw), kind, 1, _FREE, right, child)
            + b"\0" * 36
            + struct.pack("<IQ", start, size)
        )

    names = list(streams)
    directory = entry("Root Entry", 5, mini_start, len(mini), child=1 if names else _FREE)
    big_start = dict(zip(big, big_starts, strict=True))
    for number, name in enumerate(names, start=1):
        start = big_start[name] if name in big_start else mini_starts[name]
        right = number + 1 if number < len(names) else _FREE
        directory += entry(name, 2, start, len(streams[name]), right=right)

    header = (
        MAGIC
        + b"\0" * 16
        + struct.pack("<5H", 0x3E, 3, 0xFFFE, 9, 6)
        + b"\0" * 6
        + struct.pack("<9I", 0, fat_count, directory_start, 0, _CUTOFF, minifat_start,
                      len(minifat_bytes) // _SECTOR + bool(len(minifat_bytes) % _SECTOR), _END, 0)
        + struct.pack("<109I", *(list(range(fat_count)) + [_FREE] * (109 - fat_count)))
    )
    body = struct.pack(f"<{len(fat)}I", *fat)
    for data in (directory, minifat_bytes, bytes(mini), *big.values()):
        body += data.ljust(_sectors(data) * _SECTOR, b"\0")
    return header + body


@pytest.fixture(autouse=True)
def data_folder(tmp_path, monkeypatch):
    """Every test writes its scans and runs in a folder of its own, never the real one."""
    folder = tmp_path / "data"
    monkeypatch.setenv("SECRET_TRIAGE_DATA_DIR", str(folder))
    return folder


class MemoryKeychain(KeyringBackend):
    """A keychain in memory: tests never touch the machine's real one."""

    priority = 1

    def __init__(self):
        super().__init__()
        self.items: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.items.get((service, username))

    def set_password(self, service, username, password):
        self.items[service, username] = password

    def delete_password(self, service, username):
        if (service, username) not in self.items:
            raise PasswordDeleteError(username)
        del self.items[service, username]


@pytest.fixture(autouse=True)
def keychain():
    previous = keyring.get_keyring()
    memory = MemoryKeychain()
    keyring.set_keyring(memory)
    yield memory
    keyring.set_keyring(previous)


@pytest.fixture
def make_ole():
    return build_ole


ANSWER = json.dumps({"verdict": "secret", "confidence": 0.9, "reason": "a password in a script"})


@pytest.fixture
def openai_server():
    """A fake OpenAI-compatible server: (base url, requests received, replies to give first).

    Each request is kept as (path, JSON body, headers), headers read whatever their case.
    """
    received = []
    replies = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["Content-Length"])
            received.append((self.path, json.loads(self.rfile.read(length)), self.headers))
            status, body = replies.pop(0) if replies else (200, None)
            body = body or {
                "choices": [{"message": {"content": ANSWER}}],
                "usage": {"prompt_tokens": 420, "completion_tokens": 38},
            }
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # the model list, as /v1/models gives it
            data = json.dumps({"data": [{"id": "google/gemma-4-12b-qat"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}/v1", received, replies
    httpd.shutdown()


@pytest.fixture
def fake_betterleaks(monkeypatch):
    """betterleaks without the binary: every text holding Welcome1! is one finding."""
    from secret_triage.models import Candidate
    from secret_triage.scanners import betterleaks

    batches = []

    def scan(documents):
        batches.append([path for path, _ in documents])
        return [
            Candidate(
                id=f"{abs(hash(path)):016x}"[:16],
                detector="fake",
                source="filesystem",
                path=path,
                line=1,
                rule="password-assignment",
                match="Welcome1!",
                context=content,
            )
            for path, content in documents
            if "Welcome1!" in content
        ]

    monkeypatch.setattr(betterleaks, "find_binary", lambda: "betterleaks")
    monkeypatch.setattr(betterleaks, "scan", scan)
    return batches

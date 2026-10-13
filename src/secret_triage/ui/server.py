"""The web UI's server: static pages, and a JSON API over the data folder.

The pages show raw secrets, so:
- it listens on 127.0.0.1 only, never on the network;
- every API call carries the token printed at start-up: another account on the
  machine, or a web page open in the same browser, doesn't have it;
- a request naming another host than this server's own address is refused, so a
  hostile page can't reach it by pointing a domain name at 127.0.0.1.
Scans and triage runs go on in a background thread, one at a time.
"""

import hmac
import json
import re
import secrets
import sys
import threading
import webbrowser
from collections.abc import Callable
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from .. import config, doctor, labeler, prefilter, report, triage, workspace
from ..models import read_jsonl

_STATIC = Path(__file__).with_name("static")
_ASSETS = {"app.js": "text/javascript", "style.css": "text/css"}
_MAX_BODY = 1024 * 1024

_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    # the token is in the first address: it must never travel to another site
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; form-action 'none'"
    ),
}


@dataclass
class Job:
    """The scan or triage under way, as the page polls it."""

    kind: str                   # scan / triage
    scan: str = ""              # the scan it is about, once known
    state: str = "running"      # running / done / failed
    done: int = 0
    total: int | None = None
    message: str = ""


class App:
    """What the server knows between requests: its token, and the current job."""

    def __init__(self, token: str, port: int):
        self.token = token
        self.port = port
        self.job: Job | None = None
        self._lock = threading.Lock()

    def start(self, job: Job, work: Callable[[Job], None]) -> bool:
        """Run `work` in the background, unless another job is still running."""
        with self._lock:
            if self.job is not None and self.job.state == "running":
                return False
            self.job = job
        threading.Thread(target=self._run, args=(job, work), daemon=True).start()
        return True

    @staticmethod
    def _run(job: Job, work: Callable[[Job], None]) -> None:
        try:
            work(job)
        except Exception as error:  # shown on the page, the server goes on
            job.state, job.message = "failed", str(error)
        else:
            job.state = "done"


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status


def create(port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    """A server bound to 127.0.0.1, not serving yet, and the address to open, token included."""
    token = secrets.token_urlsafe(24)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.app = App(token, httpd.server_port)  # type: ignore[attr-defined]
    return httpd, f"http://127.0.0.1:{httpd.server_port}/?token={token}"


def serve(port: int = 0, open_browser: bool = True) -> None:
    """Serve the UI on 127.0.0.1 until Ctrl-C."""
    httpd, address = create(port)
    print(f"secret-triage is open at {address}", file=sys.stderr)
    print("only this machine can reach it. Ctrl-C stops it.", file=sys.stderr)
    if open_browser:
        webbrowser.open(address)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


class Handler(BaseHTTPRequestHandler):
    server_version = "secret-triage"

    @property
    def app(self) -> App:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass  # addresses carry scan names: nothing to the terminal

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _handle(self, method: str) -> None:
        if self.headers.get("Host") not in (
            f"127.0.0.1:{self.app.port}",
            f"localhost:{self.app.port}",
        ):
            self._send(HTTPStatus.FORBIDDEN, b"wrong host", "text/plain")
            return
        url = urlparse(self.path)
        query = {key: values[-1] for key, values in parse_qs(url.query).items()}
        try:
            if url.path == "/" and method == "GET":
                self._index(query)
            elif url.path.startswith("/static/") and method == "GET":
                self._asset(url.path.removeprefix("/static/"))
            elif url.path.startswith("/api/"):
                if not hmac.compare_digest(self.headers.get("X-Token", ""), self.app.token):
                    raise ApiError(HTTPStatus.FORBIDDEN, "missing or wrong token")
                self._api(method, unquote(url.path.removeprefix("/api/")), query)
            else:
                raise ApiError(HTTPStatus.NOT_FOUND, "not found")
        except ApiError as error:
            self._json(error.status, {"error": str(error)})
        except (ValueError, KeyError, OSError) as error:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})

    def _index(self, query: dict[str, str]) -> None:
        if not hmac.compare_digest(query.get("token", ""), self.app.token):
            self._send(
                HTTPStatus.FORBIDDEN,
                b"Open the address printed by `secret-triage ui`, token included.",
                "text/plain; charset=utf-8",
            )
            return
        self._send(HTTPStatus.OK, (_STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")

    def _asset(self, name: str) -> None:
        if name not in _ASSETS:
            raise ApiError(HTTPStatus.NOT_FOUND, "not found")
        self._send(HTTPStatus.OK, (_STATIC / name).read_bytes(), f"{_ASSETS[name]}; charset=utf-8")

    def _api(self, method: str, route: str, query: dict[str, str]) -> None:
        parts = route.split("/")
        if (method, route) == ("GET", "doctor"):
            checks = doctor.checks(query.get("base_url") or config.LOCAL_BASE_URL)
            self._json(HTTPStatus.OK, [asdict(check) for check in checks])
        elif (method, route) == ("GET", "job"):
            self._json(HTTPStatus.OK, asdict(self.app.job) if self.app.job else None)
        elif (method, route) == ("GET", "models"):
            self._json(HTTPStatus.OK, _served_models(query.get("base_url")))
        elif (method, route) == ("GET", "scans"):
            self._json(HTTPStatus.OK, [_scan_summary(info) for info in workspace.scans()])
        elif (method, route) == ("POST", "scans"):
            self._start_scan(self._body())
        elif parts[0] == "scans" and len(parts) in (2, 3):
            action = parts[2] if len(parts) == 3 else ""
            self._scan_route(method, _scan_path(parts[1]), action, query)
        else:
            raise ApiError(HTTPStatus.NOT_FOUND, f"no route {method} /api/{route}")

    def _scan_route(self, method: str, path: Path, action: str, query: dict[str, str]) -> None:
        if (method, action) == ("GET", ""):
            self._json(HTTPStatus.OK, _scan_detail(path))
        elif (method, action) == ("POST", "label"):
            body = self._body()
            labeler.set_label(path, str(body["id"]), body.get("label"))
            self._json(HTTPStatus.OK, {"ok": True})
        elif (method, action) == ("POST", "triage"):
            self._start_triage(path, self._body())
        elif (method, action) == ("GET", "export"):
            run = workspace.latest_run(path)
            verdicts = {v.candidate_id: v for v in run[1]} if run else {}
            lang = query.get("lang", "en")
            csv_text = report.to_fix_csv(read_jsonl(path), verdicts, lang=lang)
            self._send(
                HTTPStatus.OK,
                csv_text.encode("utf-8"),
                "text/csv; charset=utf-8",
                filename=f"{path.stem}-to-fix.csv",
            )
        elif (method, action) == ("GET", "unread"):
            unread = workspace.unread_list(path)
            text = unread.read_text(encoding="utf-8") if unread.is_file() else ""
            self._send(
                HTTPStatus.OK,
                text.encode("utf-8"),
                "text/plain; charset=utf-8",
                filename=unread.name,
            )
        else:
            raise ApiError(HTTPStatus.NOT_FOUND, f"no route {method} {action}")

    def _start_scan(self, body: dict) -> None:
        folder = Path(str(body.get("folder", "")).strip()).expanduser()
        if not folder.is_dir():
            raise ApiError(HTTPStatus.BAD_REQUEST, f"not a folder: {folder}")

        def work(job: Job) -> None:
            def progress(done: int) -> None:
                job.done = done

            out, scan = workspace.scan_folder(folder, progress=progress)
            job.scan = out.stem
            job.message = f"{scan.read} read, {len(scan.unread)} not read"

        self._started(Job("scan"), work)

    def _start_triage(self, path: Path, body: dict) -> None:
        provider = triage.provider(
            str(body.get("provider") or "local"),
            body.get("model") or None,
            body.get("base_url") or config.LOCAL_BASE_URL,
        )

        def work(job: Job) -> None:
            started = workspace.start_triage(
                path, provider, include_dropped=bool(body.get("include_dropped"))
            )
            job.total = len(started.to_send)

            def count(verdict) -> None:
                job.done += 1

            workspace.run_triage(started, provider, on_verdict=count)

        self._started(Job("triage", scan=path.stem), work)

    def _started(self, job: Job, work: Callable[[Job], None]) -> None:
        if not self.app.start(job, work):
            raise ApiError(HTTPStatus.CONFLICT, "a scan or a triage is already running")
        self._json(HTTPStatus.ACCEPTED, asdict(job))

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > _MAX_BODY:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
        body = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(body, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "expected a JSON object")
        return body

    def _json(self, status: HTTPStatus, data) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False).encode(), "application/json")

    def _send(
        self, status: HTTPStatus, body: bytes, content_type: str, filename: str | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in _HEADERS.items():
            self.send_header(name, value)
        if filename:
            safe = re.sub(r"[^\w.-]+", "_", filename)
            self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
        self.end_headers()
        self.wfile.write(body)


def _scan_path(name: str) -> Path:
    """The findings file of the scan called `name`, which must be one in the data folder."""
    folder = config.scans_dir()
    path = folder / f"{name}.jsonl"
    if "/" in name or "\\" in name or name.startswith(".") or not path.is_file():
        raise ApiError(HTTPStatus.NOT_FOUND, f"no scan called {name!r}")
    return path


def _scan_summary(info: workspace.ScanInfo) -> dict:
    run = workspace.latest_run(info.path)
    return {
        "name": info.path.stem,
        "folder": info.folder,
        "started_at": info.started_at,
        "files_read": info.files_read,
        "unread": info.unread,
        "findings": info.findings,
        "triage": _run_summary(run[0]) if run else None,
    }


def _run_summary(run) -> dict:
    return {
        "provider": run.provider,
        "model": run.model,
        "prompt_version": run.prompt_version,
        "started_at": run.started_at,
        "masked": run.masked,
    }


def _scan_detail(path: Path) -> dict:
    """The scan with every finding: raw value, context, prefilter's call, label, verdict."""
    run = workspace.latest_run(path)
    verdicts = {v.candidate_id: v for v in run[1]} if run else {}
    findings = []
    for candidate in read_jsonl(path):
        decision = prefilter.decide(candidate.match)
        verdict = verdicts.get(candidate.id)
        findings.append(
            {
                "id": candidate.id,
                "path": candidate.path,
                "line": candidate.line,
                "rule": candidate.rule,
                "value": candidate.match,
                "masked": candidate.match_masked,
                "context": candidate.context,
                "kept": decision.kept,
                "dropped_by": decision.reason,
                "label": candidate.label,
                "verdict": {
                    "verdict": verdict.verdict,
                    "confidence": verdict.confidence,
                    "reason": verdict.reason,
                    "error": verdict.error,
                }
                if verdict
                else None,
            }
        )
    return {
        "scan": _scan_summary(workspace.info(path)),
        "findings": findings,
    }


def _served_models(base_url: str | None) -> list[str]:
    """What the local model server offers, or nothing if it isn't there."""
    try:
        return doctor.served_models(base_url or config.LOCAL_BASE_URL)
    except OSError:
        return []

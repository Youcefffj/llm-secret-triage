"""The web UI's server: the application's files, and a JSON API over the data folder.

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
import shutil
import sys
import threading
import webbrowser
from collections.abc import Callable
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from .. import (
    __version__,
    config,
    doctor,
    findings,
    metrics,
    registry,
    report,
    settle,
    triage,
    vault,
    workspace,
)

_STATIC = Path(__file__).with_name("static")
_TYPES = {
    ".js": "text/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
    ".txt": "text/plain",
}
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
    label: str = ""             # what it is about: a source's name, a place
    scan: str = ""              # the scan it produced, or the last one it triaged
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
        except KeyError as error:
            self._json(HTTPStatus.NOT_FOUND, {"error": str(error.args[0] if error.args else error)})
        except (ValueError, OSError, vault.VaultError) as error:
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
        path = (_STATIC / unquote(name)).resolve()
        # only files under static/, of a known kind: nothing else of the package is served
        if (
            not path.is_relative_to(_STATIC.resolve())
            or path.suffix not in _TYPES
            or not path.is_file()
        ):
            raise ApiError(HTTPStatus.NOT_FOUND, "not found")
        self._send(HTTPStatus.OK, path.read_bytes(), f"{_TYPES[path.suffix]}; charset=utf-8")

    # ---------- the API

    def _api(self, method: str, route: str, query: dict[str, str]) -> None:
        parts = route.split("/")
        handler = _ROUTES.get((method, parts[0], len(parts)))
        if handler is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"no route {method} /api/{route}")
        handler(self, parts[1:], query)

    def overview(self, _, __) -> None:
        summary = findings.overview(findings.current())
        self._json(HTTPStatus.OK, asdict(summary))

    def list_findings(self, _, __) -> None:
        self._json(HTTPStatus.OK, [_finding(f) for f in findings.current()])

    def finding_action(self, parts: list[str], query: dict[str, str]) -> None:
        body = self._body()
        if parts == ["status"]:
            changed = findings.set_status(body["fingerprints"], body["status"], body.get("note"))
            self._json(HTTPStatus.OK, {"changed": changed})
        elif parts == ["note"]:
            findings.set_note(body["fingerprint"], str(body.get("note", "")))
            self._json(HTTPStatus.OK, {"ok": True})
        elif parts == ["export"]:
            wanted = set(body.get("fingerprints") or [])
            chosen = [f for f in findings.current() if not wanted or f.fingerprint in wanted]
            text = report.findings_csv(chosen, lang=str(body.get("lang", "en")))
            self._send(
                HTTPStatus.OK, text.encode("utf-8"), "text/csv; charset=utf-8",
                filename="secret-triage-findings.csv",
            )
        else:
            raise ApiError(HTTPStatus.NOT_FOUND, "no such action")

    def list_sources(self, _, __) -> None:
        latest = {info.source_id: info for info in findings.latest_scans() if info.source_id}
        self._json(
            HTTPStatus.OK,
            [
                {
                    **asdict(source),
                    "has_password": _has_password(source),
                    "last_scan": _scan(latest[source.id]) if source.id in latest else None,
                }
                for source in registry.sources()
            ],
        )

    def add_source(self, _, __) -> None:
        body = self._body()
        added = registry.add_source(
            body.get("name", ""),
            body.get("type", ""),
            body.get("location", ""),
            username=str(body.get("username") or ""),
            password=body.get("password") or None,
            scope=str(body.get("scope") or ""),
            tenant=str(body.get("tenant") or ""),
        )
        self._json(HTTPStatus.CREATED, asdict(added))

    def source_action(self, parts: list[str], _) -> None:
        if parts == ["check"]:
            body = self._body()
            kind = str(body.get("type", ""))
            secret = body.get("password") or None
            if not secret and body.get("id"):  # a source being edited: its kept password
                secret = registry.password(registry.source(str(body["id"])))
            check = registry.check(
                kind,
                str(body.get("location", "")),
                str(body.get("username") or ""),
                secret,
                str(body.get("tenant") or ""),
            )
            self._json(HTTPStatus.OK, asdict(check))
            return
        source = registry.source(parts[0])
        action = parts[1] if len(parts) > 1 else ""
        if action == "":
            body = self._body()
            updated = registry.update_source(
                source.id,
                name=body.get("name", source.name),
                type=body.get("type", source.type),
                location=body.get("location", source.location),
                username=str(body.get("username", source.username) or ""),
                password=body.get("password") or None,
                scope=str(body.get("scope", source.scope) or ""),
                tenant=str(body.get("tenant", source.tenant) or ""),
            )
            self._json(HTTPStatus.OK, asdict(updated))
        elif action == "delete":
            registry.remove_source(source.id)
            self._json(HTTPStatus.OK, {"ok": True})
        elif action == "check":
            check = registry.check(
                source.type,
                source.location,
                source.username,
                registry.password(source),
                source.tenant,
            )
            self._json(HTTPStatus.OK, asdict(check))
        elif action == "scan":
            self._start_scan(source.location, source.type, source)
        else:
            raise ApiError(HTTPStatus.NOT_FOUND, "no such action")

    def list_scans(self, _, __) -> None:
        self._json(HTTPStatus.OK, [_scan(info) for info in workspace.scans()])

    def one_off_scan(self, _, __) -> None:
        body = self._body()
        kind = str(body.get("type") or registry.FOLDER)
        location = str(body.get("location", "")).strip()
        login = (str(body.get("username") or ""), body.get("password") or None)
        check = registry.check(kind, location, *login)
        if not check.ok:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{check.reason}: {check.detail}")
        self._start_scan(location, kind, None, login)

    def scan_detail(self, parts: list[str], _) -> None:
        path = _scan_path(parts[0])
        info = workspace.info(path)
        run = workspace.latest_run(path)
        mine = [f for f in findings.current() if f.scan.path == path]
        self._json(
            HTTPStatus.OK,
            {
                "scan": _scan(info),
                "run": _run(run) if run else None,
                "unread": [asdict(entry) for entry in workspace.unread(path)],
                # an older scan of a place: its findings are those of the latest one
                "latest": bool(mine) or not any(
                    i.location == info.location for i in findings.latest_scans()
                ),
                "findings": [_finding(f) for f in mine],
            },
        )

    def start_triage(self, _, __) -> None:
        body = self._body()
        chosen = registry.settings()
        provider = registry.model(chosen)  # ValueError, so a 400, when no model is chosen
        exposure = registry.exposure(chosen)
        names = body.get("scans")
        if names:
            paths = [_scan_path(str(name)) for name in names]
        else:  # the latest scan of each place that was never triaged
            latest = findings.latest_scans()
            paths = [i.path for i in latest if workspace.latest_run(i.path) is None]
        if not paths:
            raise ApiError(HTTPStatus.BAD_REQUEST, "nothing left to triage")
        include_dropped = bool(body.get("include_dropped"))

        def work(job: Job) -> None:
            started = [
                workspace.start_triage(
                    path, provider, exposure=exposure, include_dropped=include_dropped
                )
                for path in paths
            ]
            job.total = sum(len(s.to_send) for s in started)

            def count(verdict) -> None:
                job.done += 1

            for begun, path in zip(started, paths, strict=True):
                job.scan = path.stem
                workspace.run_triage(begun, provider, on_verdict=count)

        self._started(Job("triage", label=f"{provider.name} · {provider.model}"), work)

    def job(self, _, __) -> None:
        self._json(HTTPStatus.OK, asdict(self.app.job) if self.app.job else None)

    def providers(self, _, __) -> None:
        chosen = registry.settings()
        self._json(
            HTTPStatus.OK,
            {
                "settings": asdict(chosen),
                "exposure": registry.exposure(chosen),
                "configured": registry.configured(),
                "has_key": _has_key(chosen.provider, chosen.base_url),
                "servers": [asdict(s) for s in doctor.local_servers(chosen.base_url)],
                "clis": {name: shutil.which(name) for name in ("claude", "codex")},
                "defaults": config.DEFAULT_MODELS,
                "base_urls": {name: triage.default_base_url(name) for name in triage.PROVIDERS},
                "hosted": triage.PROVIDERS,
                "presets": config.API_PRESETS,
            },
        )

    def provider_action(self, parts: list[str], _) -> None:
        """providers/test: a made-up finding through a model. providers/models: what an API has.

        The key is the one typed in the form, else the one kept for that API.
        """
        body = self._body()
        name = str(body.get("provider") or "local")
        if name not in triage.PROVIDERS:
            raise ValueError(f"unknown provider {name!r}")
        base_url = str(body.get("base_url") or "") or triage.default_base_url(name)
        key = str(body.get("api_key") or "") or registry.api_key(name, base_url)
        if parts == ["models"]:
            self._json(HTTPStatus.OK, {"models": triage.list_models(name, base_url, key)})
            return
        if parts != ["test"]:
            raise ApiError(HTTPStatus.NOT_FOUND, f"no route POST /api/providers/{parts[0]}")
        exposure = str(body.get("exposure") or "") or triage.default_exposure(name)
        provider = triage.provider(name, str(body.get("model") or "") or None, base_url, key)
        verdict = triage.probe(provider, exposure)
        self._json(HTTPStatus.OK, {**asdict(verdict), "exposure": exposure})

    def get_settings(self, _, __) -> None:
        chosen = registry.settings()
        self._json(HTTPStatus.OK, {**asdict(chosen), "configured": registry.configured()})

    def save_settings(self, _, __) -> None:
        body = self._body()
        key = str(body.pop("api_key", "") or "")
        if key:  # typed once, then kept in the keychain, never in settings.json
            provider = str(body.get("provider") or "")
            if provider not in ("openai-compatible", "anthropic"):
                raise ValueError(f"{provider or 'this provider'} takes no API key")
            base_url = str(body.get("base_url") or "") or triage.default_base_url(provider)
            registry.save_api_key(provider, base_url, key)
        self._json(HTTPStatus.OK, asdict(registry.save_settings(**body)))

    def get_formats(self, _, __) -> None:
        self._json(HTTPStatus.OK, _formats())

    def save_formats(self, _, __) -> None:
        entries = self._body().get("formats")
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise ApiError(HTTPStatus.BAD_REQUEST, "expected a list of formats")
        registry.save_house_formats(entries)
        self._json(HTTPStatus.OK, _formats())

    def machine(self, _, __) -> None:
        chosen = registry.settings()
        # the local server check is about a local model: an API's address is not one
        if chosen.provider != "local":
            chosen = registry.Settings()
        self._json(
            HTTPStatus.OK,
            {
                "version": __version__,
                "data_dir": str(config.data_dir()),
                "checks": [asdict(check) for check in doctor.checks(chosen.base_url, chosen.model)],
            },
        )

    # ---------- jobs and plumbing

    def _start_scan(
        self,
        location: str,
        kind: str,
        source: registry.Source | None,
        login: tuple[str, str | None] | None = None,
    ) -> None:
        def work(job: Job) -> None:
            def progress(done: int) -> None:
                job.done = done

            out, scan = workspace.scan(
                location, kind=kind, source=source, login=login, progress=progress
            )
            job.scan = out.stem
            job.message = f"{scan.read} / {len(scan.unread)} / {len(scan.candidates)}"

        self._started(Job("scan", label=source.name if source else location), work)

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
        self._send(
            status, json.dumps(data, ensure_ascii=False, default=str).encode(), "application/json"
        )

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


# (method, first part of the route, number of parts): the handler
_ROUTES: dict[tuple[str, str, int], Callable] = {
    ("GET", "overview", 1): Handler.overview,
    ("GET", "findings", 1): Handler.list_findings,
    ("POST", "findings", 2): Handler.finding_action,
    ("GET", "sources", 1): Handler.list_sources,
    ("POST", "sources", 1): Handler.add_source,
    ("POST", "sources", 2): Handler.source_action,
    ("POST", "sources", 3): Handler.source_action,
    ("GET", "scans", 1): Handler.list_scans,
    ("POST", "scans", 1): Handler.one_off_scan,
    ("GET", "scans", 2): Handler.scan_detail,
    ("POST", "triage", 1): Handler.start_triage,
    ("GET", "job", 1): Handler.job,
    ("GET", "providers", 1): Handler.providers,
    ("POST", "providers", 2): Handler.provider_action,
    ("GET", "settings", 1): Handler.get_settings,
    ("POST", "settings", 1): Handler.save_settings,
    ("GET", "machine", 1): Handler.machine,
    ("GET", "formats", 1): Handler.get_formats,
    ("POST", "formats", 1): Handler.save_formats,
}


def _has_key(provider: str, base_url: str) -> bool:
    try:
        return bool(registry.api_key(provider, base_url or triage.default_base_url(provider)))
    except vault.VaultError:
        return False


def _has_password(source: registry.Source) -> bool:
    try:
        return bool(registry.password(source))
    except vault.VaultError:
        return False


def _scan_path(name: str) -> Path:
    """The findings file of the scan called `name`, which must be one in the data folder."""
    path = config.scans_dir() / f"{name}.jsonl"
    if "/" in name or "\\" in name or name.startswith(".") or not path.is_file():
        raise ApiError(HTTPStatus.NOT_FOUND, f"no scan called {name!r}")
    return path


def _scan(info: workspace.ScanInfo) -> dict:
    run = workspace.latest_run(info.path)
    return {
        **{key: value for key, value in asdict(info).items() if key != "path"},
        "name": info.path.stem,
        "triage": _run(run)["run"] if run else None,
    }


def _run(run) -> dict:
    settings, verdicts = run
    timing = metrics.timing(verdicts)
    return {
        "run": {
            "provider": settings.provider,
            "model": settings.model,
            "prompt_version": settings.prompt_version,
            "started_at": settings.started_at,
            "exposure": settings.exposure,
        },
        "timing": asdict(timing) | {"tokens_per_second": timing.tokens_per_second},
    }


def _formats() -> dict:
    """The house formats, and how many of the current findings each one settles."""
    found = findings.current()
    named = [f.settled.name for f in found if f.settled and f.settled.by == settle.HOUSE]
    return {
        "formats": [asdict(known) for known in registry.house_formats()],
        "settled": {name: named.count(name) for name in dict.fromkeys(named)},
    }


def _finding(finding: findings.Finding) -> dict:
    candidate, verdict, settled = finding.candidate, finding.verdict, finding.settled
    return {
        "fingerprint": finding.fingerprint,
        "id": candidate.id,
        "scan": finding.scan.path.stem,
        "source_id": finding.scan.source_id,
        "source": finding.scan.source_name or finding.scan.location or finding.scan.path.stem,
        "scanned_at": finding.scan.started_at,
        "path": candidate.path,
        "line": candidate.line,
        "rule": candidate.rule,
        "value": candidate.match,
        "masked": candidate.match_masked,
        "context": candidate.context,
        "about": candidate.about,
        "kept": finding.kept,
        "dropped_by": finding.dropped_by,
        "status": finding.status,
        "note": finding.note,
        "updated_at": finding.updated_at,
        "verdict": {
            "verdict": verdict.verdict,
            "confidence": verdict.confidence,
            "reason": verdict.reason,
            "error": verdict.error,
        }
        if verdict
        else None,
        "settled": asdict(settled) if settled else None,
    }

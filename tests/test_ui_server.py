import json
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

import pytest

from secret_triage.ui import server


@pytest.fixture
def ui():
    """The UI server on a free port: (base address, token)."""
    httpd, address = server.create(0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    parsed = urlparse(address)
    yield f"{parsed.scheme}://{parsed.netloc}", parsed.query.removeprefix("token=")
    httpd.shutdown()
    httpd.server_close()


def call(base, path, token=None, body=None, host=None):
    """(status, headers, body) of one request. JSON bodies come back parsed."""
    request = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        method="POST" if body is not None else "GET",
    )
    if token:
        request.add_header("X-Token", token)
    if host:
        request.add_header("Host", host)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            status, headers, data = response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        status, headers, data = error.code, error.headers, error.read()
    if headers.get("Content-Type", "").startswith("application/json"):
        return status, headers, json.loads(data)
    return status, headers, data


def wait_for_job(base, token):
    for _ in range(200):
        _, _, job = call(base, "/api/job", token)
        if job and job["state"] != "running":
            return job
        time.sleep(0.05)
    raise AssertionError("the job never ended")


def test_the_page_needs_the_token_from_the_terminal(ui):
    base, token = ui
    assert call(base, "/")[0] == 403
    status, headers, page = call(base, f"/?token={token}")
    assert status == 200
    assert b"/static/app.js" in page
    # the address holds the token: it must not leak to another site, nor be cached
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    assert "script-src 'self'" in headers["Content-Security-Policy"]


def test_the_api_refuses_a_call_without_the_token(ui):
    base, token = ui
    assert call(base, "/api/scans")[0] == 403
    assert call(base, "/api/scans", token="wrong")[0] == 403
    assert call(base, "/api/scans", token=token)[:3:2] == (200, [])


# a hostile page pointing its own domain name at 127.0.0.1 sends its own Host
def test_a_request_for_another_host_is_refused(ui):
    base, token = ui
    assert call(base, "/api/scans", token=token, host="evil.example:80")[0] == 403


def test_static_files_are_served_and_nothing_else(ui):
    base, _ = ui
    assert call(base, "/static/app.js")[0] == 200
    assert call(base, "/static/style.css")[0] == 200
    assert call(base, "/static/../server.py")[0] == 404
    assert call(base, "/static/index.html")[0] == 404  # only through / with the token


def test_a_scan_name_outside_the_data_folder_is_not_found(ui):
    base, token = ui
    assert call(base, "/api/scans/..%2F..%2Fsecret", token)[0] == 404
    assert call(base, "/api/scans/nope", token)[0] == 404


def test_doctor_reports_on_this_machine(ui):
    base, token = ui
    status, _, checks = call(base, "/api/doctor?base_url=http://127.0.0.1:9/v1", token)
    assert status == 200
    assert {check["name"] for check in checks} >= {"gitleaks", "data", "model-server"}


def test_from_scan_to_export(ui, tmp_path, fake_gitleaks, openai_server):
    base, token = ui
    share = tmp_path / "share"
    share.mkdir()
    (share / "acces.txt").write_text("password: Welcome1!")

    # scan, in the background
    status, _, job = call(base, "/api/scans", token, {"folder": str(share)})
    assert (status, job["kind"]) == (202, "scan")
    job = wait_for_job(base, token)
    assert job["state"] == "done"
    _, _, scans = call(base, "/api/scans", token)
    assert [scan["name"] for scan in scans] == [job["scan"]]
    assert scans[0]["folder"] == str(share.resolve())

    # the finding, raw for the page on this machine
    name = job["scan"]
    _, _, detail = call(base, f"/api/scans/{name}", token)
    (finding,) = detail["findings"]
    assert (finding["value"], finding["masked"]) == ("Welcome1!", "*********")
    assert finding["kept"]
    assert finding["verdict"] is None

    # a model's opinion
    model_url, _, _ = openai_server
    body = {"provider": "local", "model": "google/gemma-4-12b-qat", "base_url": model_url}
    assert call(base, f"/api/scans/{name}/triage", token, body)[0] == 202
    assert wait_for_job(base, token)["state"] == "done"
    _, _, detail = call(base, f"/api/scans/{name}", token)
    assert detail["findings"][0]["verdict"]["verdict"] == "secret"
    assert detail["scan"]["triage"]["model"] == "google/gemma-4-12b-qat"

    # a human's answer, then the list to fix
    label = {"id": finding["id"], "label": "secret"}
    assert call(base, f"/api/scans/{name}/label", token, label)[0] == 200
    status, headers, csv_bytes = call(base, f"/api/scans/{name}/export?lang=fr", token)
    assert status == 200
    assert "attachment" in headers["Content-Disposition"]
    text = csv_bytes.decode("utf-8")
    assert "confirmé;" in text
    assert "Welcome1!" not in text


def test_one_job_at_a_time(ui, tmp_path, monkeypatch):
    base, token = ui
    started = threading.Event()
    release = threading.Event()

    def slow(folder, progress):
        started.set()
        release.wait(5)
        raise RuntimeError("stopped by the test")

    monkeypatch.setattr(server.workspace, "scan_folder", slow)
    assert call(base, "/api/scans", token, {"folder": str(tmp_path)})[0] == 202
    started.wait(5)
    status, _, error = call(base, "/api/scans", token, {"folder": str(tmp_path)})
    assert status == 409
    assert "already running" in error["error"]
    release.set()
    job = wait_for_job(base, token)
    assert (job["state"], job["message"]) == ("failed", "stopped by the test")


def test_scanning_something_that_is_not_a_folder_is_refused(ui, tmp_path):
    base, token = ui
    status, _, error = call(base, "/api/scans", token, {"folder": str(tmp_path / "nowhere")})
    assert status == 400
    assert "not a folder" in error["error"]

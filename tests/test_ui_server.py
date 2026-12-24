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


# ---------- what keeps the page to this machine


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


def test_the_application_files_are_served_and_nothing_else(ui):
    base, _ = ui
    for path in ("/static/app.js", "/static/style.css", "/static/pages/findings.js",
                 "/static/vendor/preact-htm.js", "/static/icon.svg"):
        assert call(base, path)[0] == 200, path
    assert call(base, "/static/../server.py")[0] == 404
    assert call(base, "/static/%2e%2e/server.py")[0] == 404
    assert call(base, "/static/index.html")[0] == 404  # only through / with the token


def test_a_scan_name_outside_the_data_folder_is_not_found(ui):
    base, token = ui
    assert call(base, "/api/scans/..%2F..%2Fsecret", token)[0] == 404
    assert call(base, "/api/scans/nope", token)[0] == 404


# ---------- the journey: a source, a scan, a model, a decision, an export


def test_from_a_source_to_an_export(ui, tmp_path, fake_betterleaks, openai_server):
    base, token = ui
    share = tmp_path / "share"
    share.mkdir()
    (share / "acces.txt").write_text("password: Welcome1!")
    (share / "logo.png").write_bytes(b"\x89PNG\x00")

    # a source, tested, saved
    place = {"type": "folder", "location": str(share)}
    assert call(base, "/api/sources/check", token, place)[2]["ok"]
    status, _, source = call(base, "/api/sources", token,
                             {"name": "Compta", "type": "folder", "location": str(share)})
    assert status == 201

    # scanned, in the background
    status, _, job = call(base, f"/api/sources/{source['id']}/scan", token, {})
    assert (status, job["kind"], job["label"]) == (202, "scan", "Compta")
    assert wait_for_job(base, token)["state"] == "done"
    _, _, (listed,) = call(base, "/api/sources", token)
    assert listed["last_scan"]["findings"] == 1

    # the finding, raw for the page on this machine
    _, _, (finding,) = call(base, "/api/findings", token)
    assert (finding["value"], finding["masked"]) == ("Welcome1!", "*********")
    assert finding["status"] == "new"
    assert finding["source"] == "Compta" and finding["verdict"] is None

    # a model's opinion, with the default settings pointed at a fake local server
    model_url, _, _ = openai_server
    call(base, "/api/settings", token, {"base_url": model_url})
    assert call(base, "/api/triage", token, {})[0] == 202
    assert wait_for_job(base, token)["state"] == "done"
    _, _, (finding,) = call(base, "/api/findings", token)
    assert finding["verdict"]["verdict"] == "secret"

    # a decision, a note, then the dashboard and the export
    body = {"fingerprints": [finding["fingerprint"]], "status": "confirmed"}
    assert call(base, "/api/findings/status", token, body)[2] == {"changed": 1}
    note = {"fingerprint": finding["fingerprint"], "note": "INC-42"}
    call(base, "/api/findings/note", token, note)
    _, _, overview = call(base, "/api/overview", token)
    assert overview["by_status"]["confirmed"] == 1
    assert overview["unread"] == {"binary": 1}
    status, headers, csv_bytes = call(base, "/api/findings/export", token, {"lang": "fr"})
    text = csv_bytes.decode("utf-8")
    assert "attachment" in headers["Content-Disposition"]
    assert "confirmé;Compta" in text and "INC-42" in text
    assert "Welcome1!" not in text

    # the scan page: its finding, its unread file, its run
    _, _, scans = call(base, "/api/scans", token)
    _, _, detail = call(base, f"/api/scans/{scans[0]['name']}", token)
    assert [u["reason"] for u in detail["unread"]] == ["binary"]
    assert detail["run"]["run"]["provider"] == "local"
    assert detail["latest"] is True


def test_a_one_off_scan_checks_its_location_first(ui, tmp_path):
    base, token = ui
    body = {"type": "folder", "location": str(tmp_path / "x")}
    status, _, error = call(base, "/api/scans", token, body)
    assert status == 400
    assert "missing" in error["error"]


def test_nothing_to_triage_says_so(ui):
    base, token = ui
    status, _, error = call(base, "/api/triage", token, {})
    assert status == 400
    assert "nothing left" in error["error"]


def test_one_job_at_a_time(ui, tmp_path, monkeypatch):
    base, token = ui
    started = threading.Event()
    release = threading.Event()

    def slow(location, **kwargs):
        started.set()
        release.wait(5)
        raise RuntimeError("stopped by the test")

    monkeypatch.setattr(server.workspace, "scan", slow)
    body = {"type": "folder", "location": str(tmp_path)}
    assert call(base, "/api/scans", token, body)[0] == 202
    started.wait(5)
    status, _, error = call(base, "/api/scans", token, body)
    assert status == 409
    assert "already running" in error["error"]
    release.set()
    job = wait_for_job(base, token)
    assert (job["state"], job["message"]) == ("failed", "stopped by the test")


def test_the_models_page_sees_servers_and_tests_a_provider(ui, openai_server):
    base, token = ui
    model_url, _, _ = openai_server
    call(base, "/api/settings", token, {"base_url": model_url})
    _, _, providers = call(base, "/api/providers", token)
    custom = [s for s in providers["servers"] if s["base_url"] == model_url]
    assert custom[0]["models"] == ["google/gemma-4-12b-qat"]
    assert set(providers["clis"]) == {"claude", "codex"}

    body = {"provider": "local", "model": "google/gemma-4-12b-qat", "base_url": model_url}
    status, _, result = call(base, "/api/providers/test", token, body)
    assert (status, result["verdict"], result["exposure"]) == (200, "secret", "clear")


def test_the_first_launch_sets_a_model_up_with_its_key_kept_in_the_keychain(
    ui, openai_server, data_folder, keychain
):
    base, token = ui
    api_url, received, _ = openai_server
    _, _, before = call(base, "/api/settings", token)
    assert before["configured"] is False

    form = {"provider": "openai-compatible", "base_url": api_url, "api_key": "sk-typed"}
    _, _, listed = call(base, "/api/providers/models", token, form)
    assert listed["models"] == ["google/gemma-4-12b-qat"]
    status, _, saved = call(base, "/api/settings", token, {**form, "model": "gemma"})
    assert status == 200 and "api_key" not in saved
    assert "sk-typed" not in (data_folder / "settings.json").read_text()

    # the key typed once is the one used from then on
    _, _, providers = call(base, "/api/providers", token)
    assert (providers["configured"], providers["has_key"], providers["exposure"]) == (
        True, True, "all"
    )
    assert "Mistral" in providers["presets"]
    body = {"provider": "openai-compatible", "base_url": api_url, "model": "gemma"}
    _, _, result = call(base, "/api/providers/test", token, body)
    assert (result["verdict"], result["exposure"]) == ("secret", "all")
    assert received[-1][2]["Authorization"] == "Bearer sk-typed"
    finding = received[-1][1]["messages"][1]["content"]
    assert "Welcome1!" not in finding  # the made-up value stayed on this machine


def test_with_no_model_chosen_a_triage_is_refused(ui, tmp_path, fake_betterleaks):
    base, token = ui
    call(base, "/api/settings", token, {"provider": "none"})
    status, _, error = call(base, "/api/triage", token, {})
    assert status == 400 and "no model" in error["error"]


def test_the_settings_page_reports_on_this_machine(ui, data_folder):
    base, token = ui
    _, _, machine = call(base, "/api/machine", token)
    assert machine["data_dir"] == str(data_folder)
    assert {check["name"] for check in machine["checks"]} >= {"betterleaks", "data", "model-server"}


def test_an_smb_password_goes_to_the_keychain_and_never_comes_back(ui, keychain):
    base, token = ui
    body = {"name": "Compta", "type": "smb", "location": r"\\srv\compta",
            "username": "CORP\\audit", "password": "s3cret"}
    status, _, added = call(base, "/api/sources", token, body)
    assert status == 201
    assert "s3cret" not in json.dumps(added)
    _, _, (listed,) = call(base, "/api/sources", token)
    assert (listed["username"], listed["has_password"]) == ("CORP\\audit", True)
    assert "s3cret" not in json.dumps(listed)
    assert keychain.items == {("secret-triage", added["id"]): "s3cret"}


def test_house_formats_are_saved_checked_and_counted(ui, tmp_path, fake_betterleaks):
    base, token = ui
    staff = {"name": "Matricules", "pattern": "Welcome\\d!", "action": "ignore"}
    status, _, error = call(base, "/api/formats", token, {"formats": [{**staff, "pattern": "("}]})
    assert status == 400 and "regular expression" in error["error"]

    share = tmp_path / "share"
    share.mkdir()
    (share / "acces.txt").write_text("password: Welcome1!")
    call(base, "/api/scans", token, {"type": "folder", "location": str(share)})
    wait_for_job(base, token)
    status, _, saved = call(base, "/api/formats", token, {"formats": [staff]})
    assert status == 200
    assert saved == {"formats": [staff], "settled": {"Matricules": 1}}
    _, _, (finding,) = call(base, "/api/findings", token)
    assert finding["kept"] is False and finding["dropped_by"] == "house"
    assert finding["settled"] == {"verdict": "not_secret", "by": "house", "name": "Matricules"}

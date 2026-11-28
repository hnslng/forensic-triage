"""Alpha 87: live loopback tests for the central web access boundary.

Synthetic case data only. Power, update and device actions are simulated:
``subprocess.run`` and device discovery are replaced, nothing is executed.
"""
import http.client
import json
import shutil
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from auth_helpers import TEST_PASSPHRASE, configure_auth, login
import forensic_triage.web as web
from forensic_triage.web import TriageHTTPServer

REPO = Path(__file__).resolve().parents[1]

# Every route that exists in Alpha 87 (method, path) except the two public auth routes.
PROTECTED_ROUTES = [
    ("GET", "/api/status"), ("GET", "/api/cases"), ("GET", "/api/profiles"), ("GET", "/api/profile?id=default"),
    ("GET", "/api/settings/filetypes"), ("GET", "/api/settings/crypto"), ("GET", "/api/updates"),
    ("GET", "/api/logs/recent"), ("GET", "/api/evaluation-context"), ("GET", "/api/cases/SYNTH"),
    ("GET", "/api/cases/SYNTH/report.pdf"), ("GET", "/api/cases/SYNTH/export.zip"),
    ("GET", "/api/cases/SYNTH/media/1/period-evaluations"), ("GET", "/api/media/1"),
    ("GET", "/api/media/1/files"), ("GET", "/api/media/1/tree"), ("GET", "/api/media/1/container?path=a.zip"),
    ("GET", "/api/media/1/analysis"), ("GET", "/api/unbekannt"),
    ("POST", "/api/logs/mode"), ("POST", "/api/settings/filetypes"), ("POST", "/api/settings/crypto"),
    ("POST", "/api/profiles"), ("POST", "/api/cases/start"), ("POST", "/api/cases/stop"),
    ("POST", "/api/updates/check"), ("POST", "/api/updates/install"), ("POST", "/api/updates/offline"),
    ("POST", "/api/system/power"), ("POST", "/api/scans"), ("POST", "/api/devices/eject"),
    ("POST", "/api/devices/refresh"), ("POST", "/api/media/1/decision"),
    ("POST", "/api/cases/SYNTH/media/1/period-evaluations"), ("POST", "/api/auth/logout"),
    ("DELETE", "/api/cases/SYNTH"), ("PUT", "/api/cases/SYNTH"),
]


class Client:
    def __init__(self, port):
        self.port = port
        self.host = f"127.0.0.1:{port}"
        self.cookie = None
        self.csrf = None

    def unlock(self, passphrase=TEST_PASSPHRASE):
        self.cookie, self.csrf = login(self.port, self.host, passphrase)
        return self

    def call(self, method, path, payload=None, headers=None, *, body=None, csrf=True, raw_type="application/json"):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        values = {"Host": self.host}
        if self.cookie:
            values["Cookie"] = self.cookie
        if method in {"POST", "DELETE", "PUT"}:
            values["Content-Type"] = raw_type
            if csrf and self.csrf:
                values["X-Triage-CSRF"] = self.csrf
        values.update(headers or {})
        data = body if body is not None else (json.dumps(payload) if payload is not None else ("{}" if method in {"POST", "DELETE"} else None))
        connection.request(method, path, body=data, headers=values)
        response = connection.getresponse()
        content = response.read()
        headers_out = dict(response.getheaders())
        connection.close()
        try:
            return response.status, json.loads(content), headers_out
        except ValueError:
            return response.status, content, headers_out


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSIC_TRIAGE_SETTINGS_ROOT", str(tmp_path / "settings"))
    monkeypatch.setenv("FORENSIC_TRIAGE_RELEASES_ROOT", str(tmp_path / "none"))
    monkeypatch.setenv("FORENSIC_TRIAGE_UPDATE_GUARD_FILE", str(tmp_path / "run/guard"))
    monkeypatch.setenv("FORENSIC_TRIAGE_OFFLINE_UPDATE_FILE", str(tmp_path / "state/offline.tbu"))
    configure_auth(tmp_path, monkeypatch)
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    shutil.copy(REPO / "profiles/default.yaml", profiles / "default.yaml")
    monkeypatch.setattr(web, "POWER_ACTION_REQUESTED", "")
    monkeypatch.setattr(web, "ACTIVE_CASE_SESSION", None)
    monkeypatch.setattr(web, "ACTIVE_DEVICES", set())
    monkeypatch.setattr(web, "ACTIVE_SCAN_CASES", {})
    monkeypatch.setattr(web, "DELETING_CASES", set())
    executed = []
    monkeypatch.setattr(web.subprocess, "run", lambda command, **kwargs: executed.append(command))
    monkeypatch.setattr(web, "update_job_states", lambda: {"check": False, "install": False, "offline": False})
    monkeypatch.setattr(web, "read_update_status", lambda: {"state": "unknown"})
    monkeypatch.setattr(web, "discover_media_devices", lambda: [])
    monkeypatch.setattr(web, "cached_media_discovery", lambda **_kw: ([], "", []))
    monkeypatch.setattr(web, "cached_iphone_discovery", lambda: ([], ""))
    monkeypatch.setattr(web, "cached_android_discovery", lambda: ([], ""))
    monkeypatch.setattr(web, "read_power_status", lambda force=False: {})
    instance = TriageHTTPServer(("127.0.0.1", 0), REPO / "web", tmp_path / "results", profiles / "default.yaml",
                                tmp_path / "casefiles", 180, 15)
    instance.case_store.start_case("SYNTH", "TEST")
    instance.executed = executed
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    yield instance
    instance.shutdown()
    instance.server_close()
    thread.join(5)


@pytest.mark.parametrize("method,path", PROTECTED_ROUTES)
def test_every_api_route_requires_an_unlocked_session(server, method, path):
    status, body, _ = Client(server.server_port).call(method, path)
    assert status == 401 and body["auth_required"] is True
    assert "SYNTH" not in json.dumps(body)
    assert server.executed == []


@pytest.mark.parametrize("path", ["/", "/index.html", "/app.js", "/styles.css"])
def test_static_ui_is_public_but_contains_no_case_data(server, path):
    status, body, headers = Client(server.server_port).call("GET", path)
    assert status == 200 and b"SYNTH" not in body
    assert headers["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in headers["Content-Security-Policy"]


def test_login_sets_strict_cookie_and_logout_ends_session(server):
    client = Client(server.server_port)
    status, body, headers = client.call("POST", "/api/auth/login", {"passphrase": TEST_PASSPHRASE})
    assert status == 200 and body["authenticated"] and body["csrf_token"]
    cookie = headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie
    assert TEST_PASSPHRASE not in json.dumps(body)
    client.cookie, client.csrf = cookie.split(";", 1)[0], body["csrf_token"]
    assert client.call("GET", "/api/cases")[0] == 200
    assert client.call("POST", "/api/auth/logout")[0] == 200
    assert client.call("GET", "/api/cases")[0] == 401


def test_wrong_passphrase_is_throttled(server):
    server.login_throttle.base_delay = 30
    client = Client(server.server_port)
    statuses = [client.call("POST", "/api/auth/login", {"passphrase": "falsch-falsch"})[0] for _ in range(4)]
    assert statuses == [401, 401, 401, 401]
    status, body, headers = client.call("POST", "/api/auth/login", {"passphrase": TEST_PASSPHRASE})
    assert status == 429 and int(headers["Retry-After"]) > 0 and body["retry_after"] > 0


def test_unconfigured_unlock_fails_closed(server, tmp_path, monkeypatch):
    from forensic_triage.web_auth import Credential
    server.credential = Credential(tmp_path / "missing.json")
    client = Client(server.server_port)
    status, body, _ = client.call("POST", "/api/auth/login", {"passphrase": TEST_PASSPHRASE})
    assert status == 503 and body["configured"] is False
    assert client.call("GET", "/api/auth/status")[1]["configured"] is False
    assert client.call("GET", "/api/status")[0] == 401


def test_world_writable_verifier_is_not_trusted(server, tmp_path):
    import os
    from forensic_triage.web_auth import Credential, hash_passphrase, write_auth_file
    path = tmp_path / "loose.json"
    write_auth_file(path, hash_passphrase(TEST_PASSPHRASE))
    os.chmod(path, 0o666)
    assert Credential(path).configured() is False


def test_expired_and_invalid_sessions_are_refused(server):
    client = Client(server.server_port).unlock()
    server.sessions.idle_seconds = 0.01
    time.sleep(0.05)
    status, body, _ = client.call("GET", "/api/cases")
    assert status == 401 and body["auth_state"] == "expired" and "abgelaufen" in body["error"]
    server.sessions.idle_seconds = 1800
    client.cookie = "triage_session=erfunden"
    assert client.call("GET", "/api/cases")[1]["auth_state"] == "invalid"


@pytest.mark.parametrize("headers", [
    {"Host": "attacker.invalid"}, {"Origin": "https://evil.invalid"}, {"Origin": "null"},
    {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
])
def test_foreign_host_origin_and_cross_site_are_refused_even_with_session(server, headers):
    client = Client(server.server_port).unlock()
    assert client.call("GET", "/api/cases", headers=headers)[0] == 403
    assert client.call("POST", "/api/logs/mode", {"mode": "debug"}, headers=headers)[0] == 403


def test_forwarding_headers_do_not_bypass_host_check(server):
    client = Client(server.server_port).unlock()
    status, *_ = client.call("GET", "/api/cases", headers={"Host": "attacker.invalid", "X-Forwarded-Host": f"127.0.0.1:{server.server_port}"})
    assert status == 403


def test_mutations_need_session_bound_csrf(server):
    first = Client(server.server_port).unlock()
    second = Client(server.server_port).unlock()
    assert first.call("POST", "/api/logs/mode", {"mode": "debug"}, csrf=False)[0] == 403
    assert first.call("POST", "/api/logs/mode", {"mode": "debug"}, headers={"X-Triage-CSRF": second.csrf})[0] == 403
    assert first.call("POST", "/api/logs/mode", {"mode": "normal"})[0] == 200


def test_text_plain_csrf_style_post_is_refused_without_side_effect(server):
    client = Client(server.server_port).unlock()
    body = json.dumps({"action": "reboot", "confirmation": "reboot"})
    for content_type in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"):
        assert client.call("POST", "/api/system/power", body=body, raw_type=content_type)[0] == 415
    assert server.executed == [] and web.POWER_ACTION_REQUESTED == ""


def test_offline_update_keeps_binary_type_and_needs_confirmation(server):
    client = Client(server.server_port).unlock()
    package = b"PK\x03\x04synthetic"
    assert client.call("POST", "/api/updates/offline", body=package)[0] == 415  # JSON type refused
    assert client.call("POST", "/api/updates/offline", body=package, raw_type="application/octet-stream")[0] == 409
    status, *_ = client.call("POST", "/api/updates/offline", body=package, raw_type="application/octet-stream",
                             headers={"X-Triage-Confirm": "offline-update"})
    assert status == 202 and server.executed[-1][-1] == "forensic-triage-update@offline.service"


@pytest.mark.parametrize("payload,expected", [
    ({"mode": "debug", "extra": 1}, 400),          # unexpected field
    ({"mode": "x" * 9000}, 400),                     # oversize body
])
def test_unexpected_or_oversize_payloads_are_refused(server, payload, expected):
    client = Client(server.server_port).unlock()
    assert client.call("POST", "/api/logs/mode", payload)[0] == expected


@pytest.mark.parametrize("body", [b"[1,2]", b"{broken", b'"text"'])
def test_invalid_json_structure_is_refused(server, body):
    client = Client(server.server_port).unlock()
    assert client.call("POST", "/api/cases/start", body=body)[0] == 400


@pytest.mark.parametrize("length", ["-5", "abc", "99999999999999"])
def test_invalid_content_length_is_refused(server, length):
    client = Client(server.server_port).unlock()
    raw = (f"POST /api/logs/mode HTTP/1.1\r\nHost: {client.host}\r\nCookie: {client.cookie}\r\n"
           f"X-Triage-CSRF: {client.csrf}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{{}}")
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=10) as connection:
        connection.sendall(raw.encode())
        reply = connection.recv(4096).decode(errors="replace")
    assert reply.split(" ", 2)[1] == "400"


def test_power_needs_explicit_confirmation_and_runs_once_under_parallel_requests(server):
    client = Client(server.server_port).unlock()
    assert client.call("POST", "/api/system/power", {"action": "reboot"})[0] == 409
    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(lambda _i: client.call("POST", "/api/system/power", {"action": "reboot", "confirmation": "reboot"})[0], range(4)))
    assert sorted(statuses) == [202, 409, 409, 409]
    assert len(server.executed) == 1
    # A requested power action blocks scans and update installs.
    assert client.call("POST", "/api/scans", {"case_number": "SYNTH", "operator": "T", "device_path": "/dev/sdx"})[0] == 409
    assert client.call("POST", "/api/updates/install", {"confirmation": "install"})[0] == 409


def test_update_install_needs_confirmation(server):
    client = Client(server.server_port).unlock()
    assert client.call("POST", "/api/updates/install")[0] == 409
    assert server.executed == []
    assert client.call("POST", "/api/updates/install", {"confirmation": "install"})[0] == 202


def test_case_deletion_is_blocked_while_active_or_scanned(server):
    client = Client(server.server_port).unlock()
    assert client.call("DELETE", "/api/cases/SYNTH", {"confirmation": "FALSCH"})[0] == 409
    web.set_active_case_session("SYNTH", "TEST")
    status, body, _ = client.call("DELETE", "/api/cases/SYNTH", {"confirmation": "SYNTH"})
    assert status == 409 and "Aktiver Fall" in body["error"]
    web.clear_active_case_session()
    assert web.claim_device("/dev/sdx", "SYNTH")
    status, body, _ = client.call("DELETE", "/api/cases/SYNTH", {"confirmation": "SYNTH"})
    assert status == 409 and "laufender Sichtung" in body["error"]
    web.release_device("/dev/sdx")
    assert server.case_store.case_detail("SYNTH") is not None
    assert client.call("DELETE", "/api/cases/SYNTH", {"confirmation": "SYNTH"})[0] == 200
    assert client.call("DELETE", "/api/cases/SYNTH", {"confirmation": "SYNTH"})[0] == 404  # no double execution


def test_scan_cannot_start_for_a_case_being_deleted(server):
    assert web.begin_case_deletion("SYNTH") == ""
    try:
        assert web.claim_device("/dev/sdx", "SYNTH") is False
    finally:
        web.end_case_deletion("SYNTH")


def test_scan_refuses_changed_media_identity_before_any_worker(server, monkeypatch):
    client = Client(server.server_port).unlock()
    listed = {"path": "/dev/sdx", "vendor": "SanDisk", "model": "Cruzer", "serial": "AA11", "size": 8,
              "media_type": "usb", "scan_supported": True, "media_identity": "kernel:neu"}
    monkeypatch.setattr(web, "discover_media_devices", lambda: [listed])
    monkeypatch.setattr(web, "run_isolated_scan", lambda *a, **k: pytest.fail("worker started"))
    payload = {"case_number": "SYNTH", "operator": "TEST", "device_path": "/dev/sdx",
               "expected_media_identity": "kernel:alt"}
    status, body, _ = client.call("POST", "/api/scans", payload)
    assert status == 409 and body["identity_changed"] is True and "Datenträgeridentität" in body["error"]
    monkeypatch.setattr(web, "identity_snapshot", lambda _path: {**listed, "serial": "BB22", "diskseq": "1", "boot_id": "b"})
    status, body, _ = client.call("POST", "/api/scans", {**payload, "expected_media_identity": "kernel:neu"})
    assert status == 409 and body["fields"] == ["serial"]
    assert server.case_store.case_detail("SYNTH")["media"] == []


def test_scan_worker_identity_refusal_is_audited_and_not_registered(server, monkeypatch):
    client = Client(server.server_port).unlock()
    listed = {"path": "/dev/sdx", "vendor": "SanDisk", "model": "Cruzer", "serial": "AA11", "size": 8,
              "media_type": "usb", "scan_supported": True, "media_identity": "kernel:neu"}
    monkeypatch.setattr(web, "discover_media_devices", lambda: [listed])
    monkeypatch.setattr(web, "identity_snapshot", lambda _path: {**listed, "diskseq": "1", "boot_id": "b"})
    captured = {}

    def refuse(request, **_kwargs):
        captured.update(request)
        raise web.ScanIdentityError({"kind": "identity_mismatch", "stage": "nach_inventar:001",
                                     "error": "Datenträgeridentität hat sich geändert.", "mismatches": [{"field": "diskseq"}]})

    monkeypatch.setattr(web, "run_isolated_scan", refuse)
    status, body, _ = client.call("POST", "/api/scans", {"case_number": "SYNTH", "operator": "TEST",
                                                         "device_path": "/dev/sdx", "expected_media_identity": "kernel:neu"})
    assert status == 409 and body["quarantined"] is True
    assert captured["expected_identity"]["serial"] == "AA11"
    detail = server.case_store.case_detail("SYNTH")
    assert detail["media"] == []
    audit = (server.case_store.case_path("SYNTH") / "audit.log").read_text()
    assert "identity_mismatch" in audit and "nach_inventar:001" in audit
    assert "/dev/sdx" in web.quarantined_device_paths()


def test_status_route_never_exposes_session_secrets(server):
    client = Client(server.server_port).unlock()
    status, body, _ = client.call("GET", "/api/auth/status")
    assert status == 200 and body["authenticated"] and body["csrf_token"] == client.csrf
    logs = client.call("GET", "/api/logs/recent")[1]
    assert TEST_PASSPHRASE not in json.dumps(logs) and client.cookie.split("=", 1)[1] not in json.dumps(logs)

"""Alpha 88 web regressions: case locking, idle expiry, no remote lockout (loopback, synthetic)."""
import threading

import pytest

import forensic_triage.web as web
from auth_helpers import TEST_PASSPHRASE
from forensic_triage.web_auth import LoginThrottle
from test_web_security import Client, server  # noqa: F401  (pytest fixture)


@pytest.fixture(autouse=True)
def clean_quarantine(monkeypatch):
    monkeypatch.setattr(web, "QUARANTINED_DEVICES", set())


@pytest.mark.parametrize("spelling", ["SYNTH", "SYNTH.", "SYNTH-", "SYNTH..-"])
def test_case_cannot_be_removed_while_scanned_under_any_spelling(server, monkeypatch, spelling):
    client = Client(server.server_port).unlock()
    listed = {"path": "/dev/sdx", "vendor": "V", "model": "M", "serial": "S", "size": 8, "media_type": "usb",
              "scan_supported": True, "media_identity": "kernel:1"}
    monkeypatch.setattr(web, "discover_media_devices", lambda: [listed])
    monkeypatch.setattr(web, "identity_snapshot", lambda _p: {**listed, "diskseq": "1", "boot_id": "b"})
    inside, release = threading.Event(), threading.Event()
    seen = {}

    def worker(request, **_kwargs):
        seen.update(request)
        inside.set()
        release.wait(10)
        raise web.ScanTimeoutError("synthetisch")

    monkeypatch.setattr(web, "run_isolated_scan", worker)
    scan = threading.Thread(target=client.call, args=("POST", "/api/scans", {
        "case_number": spelling, "operator": "T", "device_path": "/dev/sdx", "expected_media_identity": "kernel:1"}))
    scan.start()
    try:
        assert inside.wait(5)
        status, body, _ = client.call("DELETE", "/api/cases/SYNTH", {"confirmation": "SYNTH"})
        assert status == 409 and "laufender Sichtung" in body["error"]
    finally:
        release.set()
        scan.join(10)
    assert "/SYNTH/" in seen["results_root"].replace("\\", "/")
    assert server.case_store.case_detail("SYNTH") is not None


def test_case_cannot_be_started_while_it_is_being_removed(server):
    client = Client(server.server_port).unlock()
    assert web.begin_case_deletion("SYNTH") == ""
    try:
        status, body, _ = client.call("POST", "/api/cases/start", {"case_number": "SYNTH.", "operator": "T"})
        assert status == 409 and web.active_case_session() is None
    finally:
        web.end_case_deletion("SYNTH")


def test_background_polling_does_not_keep_a_session_alive(server):
    client = Client(server.server_port).unlock()
    now = [1000.0]
    server.sessions.clock = lambda: now[0]
    session, _ = server.sessions.get(client.cookie.split("=", 1)[1])
    session.created = session.last_seen = now[0]
    for _ in range(5):  # status polls without operator activity
        now[0] += 300
        assert client.call("GET", "/api/status")[0] == 200
    now[0] += 400  # 31.7 minutes since the last activity
    status, body, _ = client.call("GET", "/api/status")
    assert status == 401 and body["auth_state"] == "expired"


def test_operator_activity_extends_the_session(server):
    client = Client(server.server_port).unlock()
    now = [1000.0]
    server.sessions.clock = lambda: now[0]
    session, _ = server.sessions.get(client.cookie.split("=", 1)[1])
    session.created = session.last_seen = now[0]
    for _ in range(8):
        now[0] += 900
        assert client.call("GET", "/api/status", headers={"X-Triage-Activity": "1"})[0] == 200


def test_failures_from_other_addresses_never_lock_out_a_clean_client():
    throttle = LoginThrottle()
    for number in range(40):
        throttle.failure(f"192.168.1.{number}")
    assert throttle.retry_after("192.168.1.200") == 0   # operator without failures
    assert throttle.retry_after("127.0.0.1") == 0
    assert throttle.retry_after("192.168.1.1") > 0      # an offender waits while the limit is exceeded
    throttle.failure("127.0.0.1")
    assert throttle.retry_after("127.0.0.1") == 0       # local console only follows its own back-off


def test_operator_can_unlock_through_proxy_during_an_attack(server):
    for number in range(10):
        for _ in range(3):
            server.login_throttle.failure(f"10.99.0.{number}")
    status, body, _ = Client(server.server_port).call("POST", "/api/auth/login", {"passphrase": TEST_PASSPHRASE},
                                                      headers={"X-Real-IP": "192.168.1.200"})
    assert status == 200 and body["authenticated"]


def test_origin_with_port_matches_forwarded_host(server):
    client = Client(server.server_port).unlock()
    headers = {"Host": "localhost:18080", "Origin": "http://localhost:18080"}
    assert client.call("GET", "/api/cases", headers=headers)[0] == 200

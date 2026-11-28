"""Synthetic web-unlock helpers for live loopback HTTP tests (no real credentials)."""
from __future__ import annotations

import http.client
import json
import os

from forensic_triage.web_auth import hash_passphrase, write_auth_file

TEST_PASSPHRASE = "synthetic-test-passphrase"


def configure_auth(tmp_path, monkeypatch, passphrase: str = TEST_PASSPHRASE):
    path = tmp_path / "auth" / "web-auth.json"
    write_auth_file(path, hash_passphrase(passphrase))
    os.chmod(path, 0o600)
    monkeypatch.setenv("FORENSIC_TRIAGE_WEB_AUTH_FILE", str(path))
    return path


def login(port: int, host: str | None = None, passphrase: str = TEST_PASSPHRASE) -> tuple[str, str]:
    """Return (Cookie header value, CSRF token) for a fresh session."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        connection.request("POST", "/api/auth/login", body=json.dumps({"passphrase": passphrase}),
                           headers={"Host": host or f"127.0.0.1:{port}", "Content-Type": "application/json"})
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 200, body
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        return cookie, body["csrf_token"]
    finally:
        connection.close()

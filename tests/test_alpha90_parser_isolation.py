"""Alpha 90: archive parsers never run with root privileges and one archive never hides the others.

Tests marked ``root_sandbox`` run only as root on a systemd host (DEV VM, the updater's
candidate test run); they exercise the real transient sandbox, not a mock.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from forensic_triage import container_inventory as ci, parser_sandbox as ps


root_sandbox = pytest.mark.skipif(ps.mode() != "systemd", reason="nur als root auf einem systemd-Host")
LIMITS = ci.ContainerLimits(20, 50, 100, 10_000)


def make_zip(path: Path, count: int = 1, prefix: str = "Datei") -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(count):
            archive.writestr(f"{prefix}{index}.txt", "x")


def make_rar5(path: Path, files: dict[str, bytes]) -> None:
    """Minimal RAR 5.0 archive with stored files (synthetic; no RAR tool needed)."""
    import zlib

    def vint(n: int) -> bytes:
        out = bytearray()
        while True:
            b, n = n & 0x7F, n >> 7
            out.append(b | (0x80 if n else 0))
            if not n:
                return bytes(out)

    def header(body: bytes) -> bytes:
        size = vint(len(body))
        return zlib.crc32(size + body).to_bytes(4, "little") + size + body

    parts = [b"Rar!\x1a\x07\x01\x00", header(vint(1) + vint(0) + vint(0))]
    for name, data in files.items():
        encoded = name.encode()
        parts.append(header(vint(2) + vint(2) + vint(len(data)) + vint(4) + vint(len(data)) + vint(0x20)
                            + zlib.crc32(data).to_bytes(4, "little") + vint(0) + vint(1)
                            + vint(len(encoded)) + encoded) + data)
    parts.append(header(vint(5) + vint(0) + vint(0)))
    path.write_bytes(b"".join(parts))


def index(folder: Path, names: list[str], limits: ci.ContainerLimits = LIMITS) -> dict:
    files = [{"path": name, "extension": name.rsplit(".", 1)[1]} for name in names]
    return ci.index_containers(folder, files, "001", limits)


def test_archive_over_its_own_limit_does_not_stop_the_following_archives(tmp_path):
    make_zip(tmp_path / "a-riesig.zip", 500)
    make_zip(tmp_path / "b-normal.zip", 2, "Rechnung")
    catalog = index(tmp_path, ["a-riesig.zip", "b-normal.zip"])
    states = {c["path"]: (c["status"], c["entry_count"]) for c in catalog["containers"]}
    assert states == {"a-riesig.zip": ("limit_reached", 100), "b-normal.zip": ("ok", 2)}
    assert catalog["status"] == "limit_reached"  # the limit stays visible in the scan quality


def test_shared_entry_budget_still_ends_the_run(tmp_path):
    make_zip(tmp_path / "a.zip", 60)
    make_zip(tmp_path / "b.zip", 60)
    make_zip(tmp_path / "c.zip", 2)
    catalog = index(tmp_path, ["a.zip", "b.zip", "c.zip"], ci.ContainerLimits(20, 50, 100, 100))
    states = {c["path"]: c["status"] for c in catalog["containers"]}
    assert states["a.zip"] == "ok" and states["b.zip"] == "limit_reached" and states["c.zip"] == "limit_reached"


def test_unavailable_sandbox_refuses_instead_of_parsing_as_root(tmp_path, monkeypatch):
    make_zip(tmp_path / "a.zip")
    (tmp_path / "b.7z").write_bytes(b"7z\xbc\xaf\x27\x1c")
    monkeypatch.setattr(ps, "mode", lambda: "unavailable")
    monkeypatch.setattr(ci, "_seven_zip_in_process", lambda: False)
    monkeypatch.setattr(ci, "_index_7zip_archive", lambda *_a: pytest.fail("7-Zip ran outside the sandbox"))
    catalog = index(tmp_path, ["a.zip", "b.7z"])
    assert {c["status"] for c in catalog["containers"]} == {"parser_unavailable"}
    assert catalog["status"] == "incomplete" and catalog["security"]["external_7zip_privileged"] is False
    assert "Root-Rechten" in catalog["containers"][0]["error"]


def test_descriptor_handover_failure_is_reported(tmp_path, monkeypatch):
    make_zip(tmp_path / "a.zip")
    monkeypatch.setattr(ps, "_send_request", lambda *_a: (_ for _ in ()).throw(OSError("Übergabe gestört")))
    catalog = index(tmp_path, ["a.zip"])
    record = catalog["containers"][0]
    assert record["status"] == "parser_unavailable" and "Übergabe" in record["error"]
    assert catalog["status"] == "incomplete"


def test_oversized_parser_output_is_cut_and_reported():
    code, output, problem = ps.bounded_run([sys.executable, "-c", "print('x' * 2_000_000)"], (), 10, 64 * 1024)
    assert problem == "output_limit" and code is None and len(output) <= 64 * 1024


def test_parser_timeout_is_reported():
    code, _output, problem = ps.bounded_run([sys.executable, "-c", "import time; time.sleep(30)"], (), 0.5, 1024)
    assert problem == "timeout" and code is None


def test_unit_properties_grant_only_the_measured_capability(tmp_path):
    locations = ps.code_locations()
    properties, capabilities = ps.unit_properties("7zip", 256, 3, 4, locations)
    assert capabilities == ["CAP_DAC_READ_SEARCH"]
    assert "AmbientCapabilities=CAP_DAC_READ_SEARCH" in properties
    assert "CapabilityBoundingSet=CAP_DAC_READ_SEARCH" in properties
    for required in ("DynamicUser=yes", "NoNewPrivileges=yes", "PrivateNetwork=yes", "MemorySwapMax=0",
                     "RestrictAddressFamilies=AF_UNIX", "ProtectProc=invisible", "LimitFSIZE=0"):
        assert required in properties
    assert any(p.startswith("RootDirectory=") for p in properties)
    assert any("open_by_handle_at" in p and p.startswith("SystemCallFilter=~") for p in properties)
    assert not any("TemporaryFileSystem=/" in p for p in properties)  # measured: no effect for transient units


def test_socket_protocol_carries_descriptors_not_paths(tmp_path):
    import socket

    target = tmp_path / "a.zip"
    make_zip(target)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    fd = os.open(target, os.O_RDONLY)
    try:
        ps._send_request(left, {"kind": "python", "items": [{"index": 0, "format": "zip"}]}, [fd])
        request, fds = ps.receive_request(right)
        assert request["items"] == [{"index": 0, "format": "zip"}] and str(tmp_path) not in json.dumps(request)
        assert os.fstat(fds[0]).st_ino == target.stat().st_ino
        for received in fds:
            os.close(received)
    finally:
        os.close(fd)
        left.close()
        right.close()


# ---------------------------------------------------------------- real sandbox (root, systemd)

def _probe(kind: str, code: str) -> list[dict]:
    interpreter = str(ps.code_locations()["interpreter"])
    messages, timed_out, error = ps.run(kind, {"kind": kind, "items": [], "seconds": 5, "limits": {}}, [], 5, 128,
                                        command=[interpreter, "-c", code])
    assert not timed_out
    return messages if not error else [{"error": error}]


@root_sandbox
@pytest.mark.parametrize("kind", ["python", "7zip"])
def test_real_sandbox_identity(kind):
    code = ("import json; from forensic_triage.parser_sandbox import describe_process as d; "
            "print(json.dumps({'p': d()}))")
    process = next(m["p"] for m in _probe(kind, code) if "p" in m)
    assert process["uid"] != 0 and process["euid"] != 0 and process["groups"] == [process["gid"]]
    assert process["NoNewPrivs"] == "1" and process["Seccomp"] == "2"
    effective = int(process["CapEff"], 16)
    assert effective in (0, 1 << 2), process["CapEff"]  # nothing or CAP_DAC_READ_SEARCH only
    assert int(process["CapBnd"], 16) & ~(1 << 2) == 0
    assert process["network_interfaces"] in ([], ["lo"])
    # Only API filesystems, /usr and the read-only bound code paths are visible (code may live in /opt).
    assert set(process["visible_root"]) <= ps.expected_root_entries(), process["visible_root"]
    assert not {"home", "srv", "mnt", "media", "boot"} & set(process["visible_root"]) - ps.expected_root_entries()


@root_sandbox
def test_real_sandbox_hides_host_secrets_and_network(tmp_path):
    canary_dir = Path("/var/lib/triagebox-a90-canary")
    canary_dir.mkdir(exist_ok=True)
    (canary_dir / "secret.txt").write_text("SYNTHETIC-CANARY")
    os.chmod(canary_dir / "secret.txt", 0o600)
    code = r'''
import json, os, socket
r = {}
def t(name, fn):
    try:
        fn(); r[name] = "allowed"
    except BaseException as exc:
        r[name] = type(exc).__name__
t("canary", lambda: open("/var/lib/triagebox-a90-canary/secret.txt").read())
t("shadow", lambda: open("/etc/shadow").read())
t("config", lambda: os.listdir("/etc/forensic-triage"))
t("ipv4", lambda: socket.create_connection(("127.0.0.1", 80), 1))
t("ipv6", lambda: socket.create_connection(("::1", 80), 1))
t("dns", lambda: socket.getaddrinfo("example.org", 443))
t("setuid", lambda: os.setuid(0))
t("systemd", lambda: socket.socket(socket.AF_UNIX).connect("/run/systemd/private"))
print(json.dumps({"r": r}))
'''
    try:
        for kind in ("python", "7zip"):
            result = next(m["r"] for m in _probe(kind, code) if "r" in m)
            assert all(value != "allowed" for value in result.values()), (kind, result)
    finally:
        shutil.rmtree(canary_dir)


@root_sandbox
def test_real_sandbox_memory_limit_kills_only_that_parser_run(tmp_path):
    make_zip(tmp_path / "a.zip")
    code = "import json; print(json.dumps({'isolation': {}})); x = bytearray(900 * 1024 * 1024); print('survived')"
    messages = _probe("python", code)
    assert not any(m == "survived" for m in messages)
    catalog = index(tmp_path, ["a.zip"])  # the next run is unaffected
    assert catalog["containers"][0]["status"] == "ok"


@root_sandbox
@pytest.mark.skipif(ps.seven_zip_binary() is None, reason="7-Zip nicht installiert")
def test_real_7zip_lists_a_root_only_archive_of_a_foreign_owner_without_root(tmp_path):
    folder = Path("/var/lib/triagebox-a90-sevenzip")
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(mode=0o700)
    try:
        make_zip(folder / "inner.zip", 2, "Bitcoin")
        subprocess.run([ps.seven_zip_binary(), "a", "-bd", "-y", str(folder / "a.7z"), str(folder / "inner.zip")],
                       check=True, capture_output=True)
        (folder / "inner.zip").unlink()
        os.chown(folder / "a.7z", 4242, 4242)
        os.chmod(folder / "a.7z", 0o600)
        catalog = index(folder, ["a.7z"])
        record = catalog["containers"][0]
        assert record["status"] == "ok" and record["entries"][0]["path"] == "inner.zip"
        parser = catalog["security"]["seven_zip_parser"]
        assert parser["started"] is True and parser["process"]["uid"] != 0
        assert parser["sandbox"]["granted_capabilities"] == ["CAP_DAC_READ_SEARCH"]
        assert catalog["security"]["external_7zip_privileged"] is False
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@pytest.mark.skipif(ps.seven_zip_binary() is None and shutil.which("7zz") is None, reason="7-Zip nicht installiert")
def test_rar5_directory_is_listed_without_extraction(tmp_path):
    make_rar5(tmp_path / "ablage.rar", {"Rechnung.txt": b"hallo", "ordner/Bitcoin-wallet.dat": b"x"})
    catalog = index(tmp_path, ["ablage.rar"])
    record = catalog["containers"][0]
    assert record["status"] == "ok", record
    assert {e["path"] for e in record["entries"]} == {"Rechnung.txt", "ordner/Bitcoin-wallet.dat"}
    if ps.mode() == "systemd":
        assert catalog["security"]["seven_zip_parser"]["process"]["uid"] != 0


@root_sandbox
def test_real_sandbox_leaves_no_units_behind():
    listed = subprocess.run(["systemctl", "list-units", "--all", "--no-legend", f"triagebox-parser-*-{os.getpid()}-*"],
                            capture_output=True, text=True, check=False).stdout
    assert listed.strip() == ""

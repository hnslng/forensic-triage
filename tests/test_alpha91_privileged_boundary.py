"""Alpha 91 AP1: one gateway for privileged operations, and no unprotected archive parsing."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from forensic_triage import parser_sandbox as ps
from forensic_triage import privileged

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forensic_triage"

# Modules that may start processes, and why.
PROCESS_STARTERS = {
    "privileged",         # the gateway itself
    "commands",           # bounded runner used by the gateway
    "parser_sandbox",     # starts the isolated parser units (refuses without isolation)
    "container_parser",   # runs 7-Zip *inside* the parser sandbox
    "container_inventory",  # 7-Zip as a plain child only with the explicit test switch
    "scan_process",       # starts the scan worker with the command built by the gateway
    "release_trust", "offline_update", "system_migrations",  # updater, root update unit only
    "root_helper",        # separate root process with a fixed command list
    "scan_broker",        # separate root process per sighting, starts the unprivileged units
    "mobile_service",     # separate process as user triagebox-mobile with a fixed command list
    "update_transaction",  # updater and boot recovery, never imported by the service
    "web_prepare",        # root step before the start of the web service, never imported by it
}
# Literal system tool names allowed outside the gateway.
TOOL_LITERALS = {
    "parser_sandbox": {"systemd-run", "systemctl"},
    "system_migrations": {"systemctl", "systemd-run", "unshare", "mount", "blkid", "fls", "mmls", "fsstat"},
    "update_transaction": {"systemctl"},
    "root_helper": {"eject", "sync", "udevadm", "systemctl", "systemd-run"},
    "scan_broker": {"systemctl", "systemd-run"},
    "mobile_service": {"udevadm"},
    "web_prepare": {"udevadm"},
    "container_inventory": {"unshare"},
    "scan_attempts": {"umount"},  # word list for classifying error texts, not a command
}
SPAWN_ATTRIBUTES = {
    ("subprocess", "run"), ("subprocess", "Popen"), ("subprocess", "call"), ("subprocess", "check_call"),
    ("subprocess", "check_output"), ("subprocess", "getoutput"), ("subprocess", "getstatusoutput"),
    ("os", "system"), ("os", "popen"), ("os", "posix_spawn"), ("os", "posix_spawnp"),
}


def _modules():
    for path in sorted(SOURCE.glob("*.py")):
        yield path.stem, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _spawn_calls(tree: ast.AST) -> list[str]:
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            pair = (func.value.id, func.attr)
            if pair in SPAWN_ATTRIBUTES or (func.value.id == "os" and func.attr.startswith(("exec", "spawn"))):
                found.append(f"{pair[0]}.{pair[1]}:{node.lineno}")
        if isinstance(func, ast.Name) and func.id == "run_command":
            found.append(f"run_command:{node.lineno}")
    return found


def test_only_the_gateway_and_named_modules_start_processes():
    offenders = {name: calls for name, tree in _modules()
                 if name not in PROCESS_STARTERS and (calls := _spawn_calls(tree))}
    assert offenders == {}, f"Prozessstart außerhalb von privileged.py: {offenders}"


def test_system_tool_names_appear_only_in_the_gateway():
    tools = privileged.SYSTEM_TOOLS
    offenders = {}
    for name, tree in _modules():
        if name == "privileged":
            continue
        allowed = TOOL_LITERALS.get(name, set())
        # A tool name counts where it can start a program: first element of a command list,
        # or an absolute program path. Labels such as an error stage "mount" do not.
        candidates = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.List, ast.Tuple)) and node.elts and isinstance(node.elts[0], ast.Constant):
                candidates.add(node.elts[0].value)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and \
                    node.value.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")):
                candidates.add(node.value)
        hits = sorted(value for value in candidates if isinstance(value, str)
                      and os.path.basename(value) in tools and os.path.basename(value) not in allowed)
        if hits:
            offenders[name] = hits
    assert offenders == {}, f"Systemwerkzeuge außerhalb von privileged.py: {offenders}"


def test_web_service_has_no_direct_process_start():
    tree = dict(_modules())["web"]
    assert _spawn_calls(tree) == []
    assert "from .commands import run_command" not in (SOURCE / "web.py").read_text(encoding="utf-8")


# ------------------------------------------------------------------ fixed shapes

@pytest.fixture
def recorded(monkeypatch):
    calls = []

    def fake(args, **kwargs):
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 0, "1\n", "")
    monkeypatch.setattr(privileged, "run_command", fake)
    return calls


def test_valid_requests_produce_the_alpha90_command_lines(recorded):
    privileged.set_block_readonly("/dev/sdx")
    privileged.mount_readonly("/dev/sdx1", "/mnt/forensic-triage-x", "ro,nosuid,nodev,noexec,noload")
    privileged.unmount("/mnt/forensic-triage-x")
    privileged.sleuthkit_command(["fls", "-r", "-p", "-u", "-m", "/", "-o", "2048", "/dev/sdx"])
    privileged.sleuthkit_command(["mmls", "/dev/sdx"])
    privileged.probe_signatures("/dev/sdx")
    assert recorded == [
        ["blockdev", "--setro", "/dev/sdx"], ["blockdev", "--getro", "/dev/sdx"],
        ["mount", "-o", "ro,nosuid,nodev,noexec,noload", "/dev/sdx1", "/mnt/forensic-triage-x"],
        ["umount", "/mnt/forensic-triage-x"],
        ["fls", "-r", "-p", "-u", "-m", "/", "-o", "2048", "/dev/sdx"], ["mmls", "/dev/sdx"],
        ["blkid", "-p", "-o", "export", "/dev/sdx"],
    ]


@pytest.mark.parametrize("call", [
    lambda: privileged.set_block_readonly("relative"),
    lambda: privileged.set_block_readonly("/etc/shadow"),
    lambda: privileged.eject("/tmp/x"),
    lambda: privileged.mount_readonly("/dev/sdx1", "/mnt/x", "rw"),
    lambda: privileged.mount_readonly("/dev/sdx1", "/mnt/x", "ro,remount,rw"),
    lambda: privileged.mount_readonly("/dev/sdx1", "/mnt/x", "ro,uid=0"),
    lambda: privileged.mount_readonly("--bind", "/mnt/x", "ro"),
    lambda: privileged.sleuthkit_command(["icat", "/dev/sdx", "5"]),
    lambda: privileged.sleuthkit_command(["mmls", "-i", "list", "/dev/sdx"]),
    lambda: privileged.sleuthkit_command(["fsstat", "-o", "x", "/dev/sdx"]),
    lambda: privileged.sleuthkit_command(["fsstat", "/dev/sdx", "/dev/sda"]),
    lambda: privileged.inventory_query(["lsblk", "--json", "$(id)"]),
    lambda: privileged.inventory_query(["cat", "--json", "/etc/shadow"]),
    lambda: privileged.start_update_unit("rollback"),
    lambda: privileged.update_unit_state("../x"),
    lambda: privileged.schedule_power_action("halt"),
    lambda: privileged.mobile_tool(["sh", "-c", "id"], timeout=1),
])
def test_requests_outside_the_fixed_shapes_are_refused(recorded, call):
    with pytest.raises(privileged.PrivilegedRequestError):
        call()
    assert recorded == []


def test_phone_values_never_become_tool_options(recorded):
    result = privileged.mobile_tool(["adb", "-s", "--output=/etc/x", "shell"], timeout=1)
    assert result.returncode == 2 and recorded == []
    privileged.mobile_tool(["adb", "-s", "R58M123", "shell", "pm", "list", "packages", "--user", "0", "-3"], timeout=1)
    assert recorded == [["adb", "-s", "R58M123", "shell", "pm", "list", "packages", "--user", "0", "-3"]]


# ------------------------------------------------------------------ parser: never unprotected

def test_unprivileged_caller_without_test_switch_does_not_parse(monkeypatch):
    monkeypatch.delenv("FORENSIC_TRIAGE_PARSER_SANDBOX", raising=False)
    monkeypatch.setattr(ps.os, "geteuid", lambda: 1000)
    assert ps.mode() == "unavailable"
    messages, timed_out, error = ps.run("python", {"items": []}, [], 1, 64)
    assert messages == [] and not timed_out and "nicht verfügbar" in error


def test_test_switch_is_ignored_for_root(monkeypatch):
    monkeypatch.setenv("FORENSIC_TRIAGE_PARSER_SANDBOX", ps.UNSANDBOXED_TEST_SWITCH)
    monkeypatch.setattr(ps.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ps, "_first_executable", lambda _candidates: None)
    monkeypatch.setattr(ps.sys, "platform", "linux")
    assert ps.mode() == "unavailable"


def test_legacy_parser_protocol_refuses_without_privilege_drop(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("prüft den unprivilegierten Aufrufer")
    request = {"items": [], "seconds": 5, "limits": {}}
    result = subprocess.run([sys.executable, "-m", "forensic_triage.container_parser"], input=json.dumps(request),
                            capture_output=True, text=True, timeout=30,
                            env={**os.environ, "PYTHONPATH": str(SOURCE.parent)})
    lines = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    assert any("verweigert" in line.get("fatal", "") for line in lines), lines
    assert not any("done" in line for line in lines)


def test_web_service_refuses_to_start_with_the_test_switch(monkeypatch):
    from forensic_triage import web
    monkeypatch.setattr(sys, "argv", ["forensic-triage-web"])
    monkeypatch.setenv("FORENSIC_TRIAGE_PARSER_SANDBOX", ps.UNSANDBOXED_TEST_SWITCH)
    monkeypatch.setattr(web, "serve", lambda *a, **k: pytest.fail("service started"))
    with pytest.raises(SystemExit, match="Testschalter"):
        web.main()


def test_only_empty_root_owned_leftovers_count_as_stale_mountpoints(tmp_path, monkeypatch):
    monkeypatch.setattr(ps, "SANDBOX_ROOT", tmp_path)
    (tmp_path / "opt" / "tbx-candidate" / "src").mkdir(parents=True)
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "secret").write_text("x")
    (tmp_path / "link").symlink_to("/etc")
    (tmp_path / "nested" / "deep").mkdir(parents=True)
    (tmp_path / "nested" / "deep" / "f").write_text("x")
    expected = {"opt"} if os.geteuid() == 0 else set()  # unprivileged test runs own the entries
    assert ps.stale_mountpoints() == expected

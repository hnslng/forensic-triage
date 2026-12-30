"""The only gateway for operations that need root or act on devices (Alpha 91, AP1).

Every external program that changes device state, mounts, reads raw block devices,
talks to phones or controls system units is started here and nowhere else. Each
operation has a fixed name and a fixed argument shape; callers never pass program
names, free command lines or mount options. ``tests/test_alpha91_privileged_boundary.py``
enforces this boundary.

The installed web service has no rights (Alpha 92). With ``FORENSIC_TRIAGE_HELPER_SOCKET`` set, ejecting,
power and update actions are requested from the root helper; there is no way back to doing them here.
Without that setting (development, tests, command line) they run in the calling process.

Not routed through here, on purpose:

* read-only inventory commands that work without root (``lsblk``, ``findmnt``);
* the archive parser sandbox (``parser_sandbox``), which starts its own transient
  units and refuses to parse without isolation;
* the updater modules (``release_trust``, ``offline_update``, ``system_migrations``),
  which run only inside the root update unit.

Arguments are validated defensively (absolute paths, no option-like values, fixed
choices); valid inputs behave exactly as the direct calls in Alpha 90 did.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Literal

from . import helper_client, medium_access, mobile_service
from .commands import run_command

# Every program name that may only appear in this module (enforced by a test).
SLEUTHKIT_TOOLS = frozenset({"mmls", "fsstat", "fls"})
MOBILE_TOOLS = frozenset({"adb", "idevice_id", "ideviceinfo", "idevicepair", "ideviceinstaller", "ifuse",
                          "fusermount3", "fusermount"})
SYSTEM_TOOLS = frozenset({"blockdev", "mount", "umount", "blkid", "eject", "udevadm", "sync", "systemctl",
                          "systemd-run", "unshare", "vcgencmd"})
PRIVILEGED_TOOLS = SLEUTHKIT_TOOLS | MOBILE_TOOLS | SYSTEM_TOOLS

UPDATE_ACTIONS = ("check", "install", "offline")
POWER_ACTIONS = ("reboot", "poweroff")
THROTTLED = Path("/sys/devices/platform/soc/soc:firmware/get_throttled")
_SAFE_TOKEN = re.compile(r"[A-Za-z0-9._:@/+=,-]{1,200}")


class PrivilegedRequestError(ValueError):
    """A request to the privileged layer did not match its fixed shape."""


def _path(value: Path | str, *, device: bool = False) -> str:
    text = str(value)
    if not text.startswith("/") or "\0" in text or "\n" in text or (device and not text.startswith("/dev/")):
        raise PrivilegedRequestError(f"unzulässiger Pfad: {text[:80]}")
    return text


def _token(value: object) -> str:
    text = str(value)
    if text.startswith("-") or not _SAFE_TOKEN.fullmatch(text):
        raise PrivilegedRequestError(f"unzulässiger Parameter: {text[:40]}")
    return text


# ------------------------------------------------------------------ block devices

def set_block_readonly(device: Path | str) -> str:
    """Set the kernel read-only flag of one block node and return ``blockdev --getro``."""
    node = _path(device, device=True)
    run_command(["blockdev", "--setro", node])
    return run_command(["blockdev", "--getro", node], capture_output=True).stdout.strip()


def probe_signatures(device: Path | str) -> subprocess.CompletedProcess[str]:
    """Low-level ``blkid`` probe of a whole disk (no cache, no udev database)."""
    return run_command(["blkid", "-p", "-o", "export", _path(device)], check=False, capture_output=True)


def sleuthkit_command(args: list[str]) -> str:
    """Run one read-only Sleuth Kit call and return its output.

    Accepted shapes only: ``[tool, device]``, ``[tool, -o N, device]`` and for ``fls`` the
    recursive bodyfile form ``[fls, -r, -p, -u, -m, /, (-o N,) device]``.
    """
    if not args or args[0] not in SLEUTHKIT_TOOLS:
        raise PrivilegedRequestError(f"unbekanntes TSK-Werkzeug: {str(args[:1])[:30]}")
    tool, rest = args[0], list(args[1:])
    clean = [tool]
    if tool == "fls" and rest[:5] == ["-r", "-p", "-u", "-m", "/"]:
        clean += rest[:5]
        rest = rest[5:]
    if rest[:1] == ["-o"]:
        if len(rest) < 2 or not rest[1].isdigit():
            raise PrivilegedRequestError("ungültiger Sektoroffset")
        clean += rest[:2]
        rest = rest[2:]
    if len(rest) != 1:
        raise PrivilegedRequestError("unzulässige TSK-Parameter")
    clean.append(_path(rest[0]))
    if medium_access.ACTIVE is not None:
        return medium_access.ACTIVE.sleuthkit(clean)
    # Names that are not valid UTF-8 survive as surrogates and are escaped when written.
    return run_command(clean, capture_output=True, errors="surrogateescape").stdout


# ------------------------------------------------------------------ read-only inventory (no root needed)

INVENTORY_TOOLS = frozenset({"lsblk", "findmnt"})


def inventory_query(args: list[str], *, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    """``lsblk``/``findmnt`` with JSON output. Kept here so that this module is the one place
    that starts device-related processes; neither tool needs root."""
    if not args or args[0] not in INVENTORY_TOOLS or "--json" not in args:
        raise PrivilegedRequestError(f"unzulässige Inventarabfrage: {str(args[:1])[:30]}")
    for item in args[1:]:
        if not (item.startswith("/") or re.fullmatch(r"--?[a-z]+|[A-Z:,]+", item)):
            raise PrivilegedRequestError(f"unzulässiger Parameter: {item[:40]}")
    return run_command(list(args), capture_output=True, text=True, check=True, timeout=timeout)


# ------------------------------------------------------------------ mounts

# The only mount options the gateway accepts (read-only plus journal-replay suppression).
MOUNT_OPTIONS = frozenset({"ro", "nosuid", "nodev", "noexec", "noload", "norecovery"})


def mount_readonly(source: Path | str, mountpoint: Path | str, options: str) -> None:
    """Mount *source* read-only at *mountpoint* with options from ``MOUNT_OPTIONS`` only."""
    parts = options.split(",")
    if "ro" not in parts or not set(parts) <= MOUNT_OPTIONS or len(parts) != len(set(parts)):
        raise PrivilegedRequestError(f"unzulässige Mountoptionen: {options[:60]}")
    run_command(["mount", "-o", options, _path(source, device=True), _path(mountpoint)])


def unmount(mountpoint: Path | str) -> None:
    run_command(["umount", _path(mountpoint)])


def detach_mount(mountpoint: Path | str) -> None:
    """Detach at once; the file system stays usable for whoever already holds a descriptor."""
    run_command(["umount", "-l", _path(mountpoint)], capture_output=True)


def scan_worker_command(base: list[str]) -> list[str]:
    """Start the scan worker in a private mount namespace on Linux so its mounts cannot leak."""
    unshare = shutil.which("unshare")
    # Without root there is neither the right to mount nor to create the namespace, so nothing can leak.
    if sys.platform.startswith("linux") and unshare and os.geteuid() == 0:
        return [unshare, "--mount", "--propagation", "private", "--", *base]
    return list(base)


# ------------------------------------------------------------------ removable media

def flush_buffers() -> None:
    if helper_client.service_socket():
        return  # part of the helper's ejection
    run_command(["sync"])


def eject(device: Path | str) -> None:
    node, helper = _path(device, device=True), helper_client.service_socket()
    if helper:
        helper_client.ask(helper, "eject", **helper_client.medium(node))
        return
    run_command(["/usr/bin/eject", node], capture_output=True)


def reactivate_ejected(device: Path | str) -> None:
    """Close the tray / reactivate a software-ejected USB disk."""
    node, helper = _path(device, device=True), helper_client.service_socket()
    if helper:
        helper_client.ask(helper, "reactivate", **helper_client.medium(node))
        return
    run_command(["/usr/bin/eject", "-t", node], capture_output=True, timeout=2.0)


def settle_devices() -> None:
    if helper_client.service_socket():
        return  # part of the helper's reactivation
    run_command(["/usr/bin/udevadm", "settle"], capture_output=True, timeout=2.0)


# ------------------------------------------------------------------ system actions

def schedule_power_action(action: Literal["reboot", "poweroff"]) -> None:
    """Run reboot/poweroff in a transient unit after 3 s so the HTTP answer still reaches the browser."""
    if action not in POWER_ACTIONS:
        raise PrivilegedRequestError("ungültige Systemaktion")
    if helper_client.service_socket():
        helper_client.ask(helper_client.service_socket(), "power", action=action)
        return
    subprocess.run(
        ["/usr/bin/systemd-run", "--quiet", "--collect", "--unit=triagebox-power-action", "--on-active=3s",
         "/usr/bin/systemctl", "--no-wall", action],
        check=True, capture_output=True, text=True, timeout=5,
    )


def start_update_unit(action: str) -> None:
    if action not in UPDATE_ACTIONS:
        raise PrivilegedRequestError("ungültige Update-Aktion")
    if helper_client.service_socket():
        helper_client.ask(helper_client.service_socket(), "update", action=action)
        return
    subprocess.run(["/usr/bin/systemctl", "start", "--no-block", f"forensic-triage-update@{action}.service"],
                   check=True, capture_output=True, text=True, timeout=5)


def update_unit_state(action: str) -> subprocess.CompletedProcess[str]:
    if action not in UPDATE_ACTIONS:
        raise PrivilegedRequestError("ungültige Update-Aktion")
    return subprocess.run(["/usr/bin/systemctl", "is-active", f"forensic-triage-update@{action}.service"],
                          check=False, capture_output=True, text=True, timeout=2)


def power_supply_status() -> str:
    """Raspberry Pi firmware throttling flags.

    The kernel offers them to everybody in sysfs; ``vcgencmd`` needs access to ``/dev/vcio``."""
    try:
        return f"throttled=0x{int(THROTTLED.read_text(encoding='ascii').strip(), 16):x}"
    except (OSError, ValueError):
        pass
    return subprocess.run(["/usr/bin/vcgencmd", "get_throttled"], check=True, capture_output=True,
                          text=True, timeout=2).stdout


# ------------------------------------------------------------------ phones

def mobile_tool(args: list[str], *, timeout: float, check: bool = False) -> subprocess.CompletedProcess[str]:
    """Run one phone tool (adb, libimobiledevice, ifuse) with validated arguments.

    The installed service sets ``FORENSIC_TRIAGE_MOBILE_SOCKET``: the phone service then runs the tool as
    its own user and offers only its fixed command list. If it does not answer, the call fails; a tool is
    never started here as root instead. Without the variable (development, tests) the tool runs directly.
    """
    if not args or args[0] not in MOBILE_TOOLS:
        raise PrivilegedRequestError(f"unbekanntes Telefonwerkzeug: {str(args[:1])[:30]}")
    clean = [args[0]]
    try:
        for item in args[1:]:
            text = str(item)
            # Options of the fixed tools are allowed; values must be plain tokens or absolute paths.
            if text.startswith("/"):
                clean.append(_path(text))
            elif re.fullmatch(r"-{1,2}[A-Za-z0-9][A-Za-z0-9_-]{0,20}", text):
                clean.append(text)
            else:
                clean.append(_token(text))
    except PrivilegedRequestError as exc:
        # A value from a connected (possibly hostile) phone must never become an option of the tool.
        return subprocess.CompletedProcess(clean, 2, "", f"Parameter abgewiesen: {exc}")
    service = os.environ.get(mobile_service.SOCKET_VARIABLE, "")
    if not service:
        return run_command(clean, check=check, capture_output=True, timeout=timeout)
    request = mobile_service.recognise(clean)
    if request is None:
        return subprocess.CompletedProcess(clean, 2, "", "Parameter abgewiesen: vom Telefon-Dienst nicht angeboten")
    completed = subprocess.CompletedProcess(clean, *mobile_service.call(service, *request))
    if check:
        completed.check_returncode()
    return completed


def describe() -> dict[str, Any]:
    """Machine-readable list of the privileged vocabulary (documentation and tests)."""
    return {"tools": sorted(PRIVILEGED_TOOLS), "update_actions": list(UPDATE_ACTIONS),
            "power_actions": list(POWER_ACTIONS)}

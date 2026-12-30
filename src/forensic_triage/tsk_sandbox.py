"""Sleuth Kit and ``blkid`` without root, limited to one device (Alpha 92 AP8).

One transient unit per sighting: dynamic user, no capability, no network, empty root directory. The
group of the device node gives read access, and the unit's device filter allows only the chosen medium.
Without that filter the group would open every disk, so the process first checks that a device which was
not allowed is really refused; otherwise nothing is analysed.

The broker (root) starts the unit and sends fixed requests; the process inside never gets a command line.
"""

from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):  # started by path inside the sandbox
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "forensic_triage"

from . import job_channel, layout, privileged  # noqa: E402

REPLY_LIMIT = 64 * 1024 * 1024
TOOLS = ("mmls", "fsstat", "fls")
# World-accessible device nodes that no sandbox here allows: only the device filter can refuse them.
PROBES = ("/dev/fuse", "/dev/net/tun")


def tool_arguments(request: dict[str, Any]) -> list[str]:
    tool, offset = request.get("tool"), request.get("offset")
    if tool not in TOOLS or not (offset is None or type(offset) is int and 0 <= offset < 2**63):
        raise ValueError("unzulässiger Aufruf")
    listing = ["-r", "-p", "-u", "-m", "/"] if tool == "fls" else []
    return [tool, *listing, *([] if offset is None else ["-o", str(offset)])]


def filter_problem(probes: tuple[str, ...] = PROBES) -> str:
    """Empty if the device filter works. Unclear counts as a problem."""
    for probe in probes:
        try:
            os.close(os.open(probe, os.O_RDONLY | os.O_NONBLOCK))
            return f"{probe} ist trotz Gerätefilter lesbar"
        except OSError as exc:
            if exc.errno == errno.EPERM:
                return ""
    return "Gerätefilter nicht prüfbar"


def answer(request: dict[str, Any], device: str) -> dict[str, Any]:
    try:
        if request.get("op") == "layout":
            return {"ok": True, "type": layout.direct_filesystem(Path(device))}
        arguments = tool_arguments(request)
        return {"ok": True, "output": privileged.sleuthkit_command([*arguments, device])}
    except layout.UnsupportedLayoutError as exc:
        return {"ok": False, "error": "layout", "layout": exc.layout, "message": str(exc)}
    except subprocess.TimeoutExpired as exc:
        return {"ok": False, "error": "timeout", "command": list(exc.cmd), "timeout": exc.timeout}
    except subprocess.CalledProcessError as exc:
        return {"ok": False, "error": "exit", "command": list(exc.cmd), "code": exc.returncode,
                "stderr": str(exc.stderr or "")[-2000:]}
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": "failed", "message": f"{type(exc).__name__}: {exc}"[:500]}


def serve(connection: socket.socket, device: str, probes: tuple[str, ...] = PROBES) -> None:
    problem = filter_problem(probes)
    if not problem and os.geteuid() == 0:
        problem = "Sandbox läuft als root"
    job_channel.send(connection, {"ready": not problem, "problem": problem, "uid": os.geteuid()})
    if problem:
        return
    while True:
        try:
            request, _fds = job_channel.receive(connection, limit=4096)
        except job_channel.ChannelClosed:
            return
        reply = answer(request, device)
        if len(json.dumps(reply)) > REPLY_LIMIT:
            reply = {"ok": False, "error": "failed", "message": "Ausgabe zu groß"}
        job_channel.send(connection, reply)


if __name__ == "__main__":
    serve(socket.socket(fileno=os.dup(0)), sys.argv[1])

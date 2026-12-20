"""Separate parser process for archive directory metadata (ZIP, ISO, 7z, RAR).

The scan worker opens every container through :mod:`evidence_access` and sends
only the already verified file descriptors (``SCM_RIGHTS`` over the socket on
standard input, see :mod:`parser_sandbox`). The process never receives or
resolves a path on the medium or the host.

Since Alpha 90 a scan worker running as root starts this module only inside a
transient systemd sandbox: fresh dynamic UID, empty root directory with ``/usr``
and the release code read-only, no network, seccomp, cgroup memory and task
limits. Inside, before any untrusted byte is parsed, the resource limits below
are applied as a second layer:

* address space, CPU seconds, open files, no core dumps and a file-size limit of
  zero (the process cannot create or grow files).

ZIP and ISO are parsed in this process; 7z and RAR are listed by ``7z l -slt`` as
a child process per archive, each with its own time, memory and output limit, so
a hostile archive only affects itself. The legacy root path (``unshare --net``
plus a switch to ``nobody``) is kept only for the stdin protocol of older callers.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Callable

PARSER_ISOLATION_VERSION = 3


def _apply_limits(seconds: float, memory_mb: int, max_fd: int, address_space: bool = True) -> list[str]:
    applied: list[str] = []
    try:
        import resource
    except ImportError:  # pragma: no cover - non-POSIX
        return applied

    def limit(name: str, value: int) -> None:
        kind = getattr(resource, name, None)
        if kind is None:
            return
        try:
            _soft, hard = resource.getrlimit(kind)
            target = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(kind, (target, target))
            applied.append(name)
        except (OSError, ValueError):
            pass

    limit("RLIMIT_CORE", 0)
    limit("RLIMIT_FSIZE", 0)
    limit("RLIMIT_CPU", max(1, int(seconds) + 2))
    limit("RLIMIT_NOFILE", max(32, max_fd + 16))
    if address_space and sys.platform.startswith("linux"):
        limit("RLIMIT_AS", max(64, memory_mb) * 1024 * 1024)
    return applied


def _drop_privileges(user: str) -> dict[str, Any]:
    if os.geteuid() != 0:
        # Legacy protocol without sandbox and without a privilege drop: never parse unprotected.
        raise PermissionError("Parser ohne Sandbox und ohne Rechteabgabe verweigert")
    import ctypes
    import pwd

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        PR_SET_NO_NEW_PRIVS = 38
        libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    except (AttributeError, OSError):
        pass
    entry = pwd.getpwnam(user)
    os.setgroups([])
    os.setresgid(entry.pw_gid, entry.pw_gid, entry.pw_gid)
    os.setresuid(entry.pw_uid, entry.pw_uid, entry.pw_uid)
    if os.geteuid() == 0 or os.getuid() == 0:
        raise PermissionError("privilege drop failed")
    try:
        os.setuid(0)
    except PermissionError:
        pass
    else:  # pragma: no cover - must never happen after setresuid
        raise PermissionError("privileges could be regained")
    return {"privileges": "dropped", "uid": entry.pw_uid, "user": user}


def load_parsers() -> None:
    """Import everything parsing needs *before* privileges are dropped.

    Release directories can be readable by root only (the updater works with
    ``umask 077``; offline releases are 0700). After the switch to the parser
    user no further module of this installation can be loaded.
    """
    import codecs
    import zipfile  # noqa: F401

    import pycdlib  # noqa: F401

    from . import container_inventory  # noqa: F401

    for encoding in ("cp437", "utf-8", "utf-16", "utf-16-be", "latin-1", "ascii"):
        codecs.lookup(encoding)


def run(request: dict[str, Any], emit: Callable[[dict[str, Any]], None]) -> None:
    """Index each descriptor and report it immediately; one bad archive never hides others."""
    from .container_inventory import ContainerLimits, index_opened_python_container

    started = time.monotonic()
    deadline = started + float(request["seconds"])
    limits = ContainerLimits(**request["limits"])
    total = int(request.get("total_entries", 0))
    truncated = False
    for item in request["items"]:
        if truncated or time.monotonic() >= deadline or total >= limits.max_total_entries:
            emit({"index": item["index"], "skipped": True})
            truncated = True
            continue
        indexed = index_opened_python_container(int(item["fd"]), str(item["format"]), limits, deadline, total)
        total += len(indexed.get("entries", []))
        # Alpha 90: an archive that only hit its own entry limit no longer stops the others;
        # only the shared budget (total entries, deadline) ends the run.
        emit({"index": item["index"], **indexed})


def _emit(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def _seven_zip_limits(memory_mb: int, cpu_seconds: int) -> Callable[[], None]:
    def apply() -> None:  # runs in the 7-Zip child before exec
        import resource
        for name, value in (("RLIMIT_CORE", 0), ("RLIMIT_FSIZE", 0), ("RLIMIT_CPU", cpu_seconds),
                            ("RLIMIT_AS", memory_mb * 1024 * 1024)):
            kind = getattr(resource, name, None)
            if kind is not None and (name != "RLIMIT_AS" or sys.platform.startswith("linux")):
                try:
                    resource.setrlimit(kind, (value, value))
                except (OSError, ValueError):
                    pass
    return apply


def _descriptor_path(fd: int) -> str:
    """Path through which the 7-Zip child re-reads exactly the inherited descriptor."""
    return f"/proc/self/fd/{fd}" if sys.platform.startswith("linux") else f"/dev/fd/{fd}"


def run_seven_zip(request: dict[str, Any], emit: Callable[[dict[str, Any]], None]) -> None:
    """List each 7z/RAR descriptor with its own 7-Zip child; one failure never hides the others."""
    from .container_inventory import ContainerLimits, interpret_7zip_output
    from .parser_sandbox import bounded_run, seven_zip_binary

    limits = ContainerLimits(**request["limits"])
    deadline = time.monotonic() + float(request["seconds"])
    total = int(request.get("total_entries", 0))
    binary = seven_zip_binary()
    memory_mb = int(request.get("memory_mb", 512))
    output_limit = int(request.get("output_limit_bytes", 16 * 1024 * 1024))
    truncated = False
    for item in request["items"]:
        if truncated or time.monotonic() >= deadline or total >= limits.max_total_entries:
            emit({"index": item["index"], "skipped": True})
            truncated = True
            continue
        if binary is None:
            emit({"index": item["index"], "status": "tool_unavailable", "encrypted": False, "truncated": False,
                  "entries": [], "error": "7z/7zz ist nicht installiert"})
            continue
        fd = int(item["fd"])
        remaining = max(0.05, deadline - time.monotonic())
        try:
            returncode, output, problem = bounded_run(
                [binary, "l", "-slt", "-bd", "--", _descriptor_path(fd)], (fd,), remaining,
                output_limit, _seven_zip_limits(memory_mb, max(1, int(remaining) + 1)))
        except OSError as exc:
            emit({"index": item["index"], "status": "parser_failed", "encrypted": False, "truncated": False,
                  "entries": [], "error": f"7-Zip nicht startbar: {exc}"[:300]})
            continue
        if problem == "timeout":
            indexed = {"status": "limit_reached", "encrypted": False, "truncated": True, "entries": [],
                       "error": "Zeitlimit beim Lesen des Archivverzeichnisses erreicht"}
        elif problem == "output_limit":
            indexed = {"status": "parser_resource_limit", "encrypted": False, "truncated": True, "entries": [],
                       "error": "Ausgabe des Parsers überschreitet die Grenze"}
        elif returncode is not None and returncode < 0:
            indexed = {"status": "parser_failed", "encrypted": False, "truncated": False, "entries": [],
                       "error": f"7-Zip durch Signal {-returncode} beendet (Ressourcenlimit oder Absturz)"}
        else:
            indexed = interpret_7zip_output(int(returncode or 0), output.decode("utf-8", errors="replace"),
                                            limits, total)
        total += len(indexed.get("entries", []))
        # Alpha 90: an archive that only hit its own entry limit no longer stops the others;
        # only the shared budget (total entries, deadline) ends the run.
        emit({"index": item["index"], **indexed})


def main_socket() -> None:
    """Protocol since Alpha 90: request and descriptors arrive on the socket at fd 0."""
    import socket

    try:
        from .parser_sandbox import describe_process, receive_request

        with socket.socket(fileno=os.dup(0)) as channel:
            request, fds = receive_request(channel)
        os.close(0)
        os.open(os.devnull, os.O_RDONLY)  # fd 0 again, so 7-Zip never reads the socket
        items = request.get("items", [])
        if len(fds) != len(items):
            raise ValueError("Anzahl der übergebenen Deskriptoren stimmt nicht")
        for item, fd in zip(items, fds):
            item["fd"] = fd
        kind = request.get("kind")
        if kind == "python":
            load_parsers()
        # 7-Zip children get their own address-space limit; the supervisor is bounded by the cgroup.
        applied = _apply_limits(float(request["seconds"]), int(request.get("memory_mb", 512)), max(fds or [0]),
                                address_space=kind != "7zip")
        privileges = {"privileges": "unprivileged_caller" if os.geteuid() else "root", "uid": os.geteuid()}
        if os.geteuid() == 0:
            raise PermissionError("Parser darf nicht als root laufen")
        _emit({"isolation": {"version": PARSER_ISOLATION_VERSION, "limits": applied, **privileges,
                             "sandbox": request.get("sandbox", {}), "process": describe_process()}})
        if kind == "python":
            run(request, _emit)
        elif kind == "7zip":
            run_seven_zip(request, _emit)
        else:
            raise ValueError("unbekannter Parsertyp")
        _emit({"done": True})
    except Exception as exc:  # report, never crash silently
        _emit({"fatal": f"{type(exc).__name__}: {exc}"[:300]})


def main() -> None:
    """Socket protocol (Alpha 90) when fd 0 is a socket; otherwise the legacy protocol
    (stdin JSON, inherited descriptors): isolation, one line per archive, ``done``."""
    import stat as _stat
    try:
        socket_input = _stat.S_ISSOCK(os.fstat(0).st_mode)
    except OSError:
        socket_input = False
    if socket_input or "--fd-socket" in sys.argv[1:]:
        main_socket()
        return
    try:
        request = json.loads(sys.stdin.read(1024 * 1024))
        fds = [int(item["fd"]) for item in request.get("items", [])]
        load_parsers()
        applied = _apply_limits(float(request["seconds"]), int(request.get("memory_mb", 512)), max(fds or [0]))
        privileges = _drop_privileges(str(request.get("user") or "nobody"))
        _emit({"isolation": {"version": PARSER_ISOLATION_VERSION, "limits": applied, **privileges}})
        run(request, _emit)
        _emit({"done": True})
    except Exception as exc:  # report, never crash silently
        _emit({"fatal": f"{type(exc).__name__}: {exc}"[:300]})


if __name__ == "__main__":
    main()

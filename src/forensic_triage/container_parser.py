"""Separate parser process for ZIP and ISO directory metadata.

The scan worker opens every container through :mod:`evidence_access` and passes
only the already verified file descriptors to this process. The process never
receives or resolves a path on the medium or the host.

Restrictions applied before any untrusted byte is parsed (where the platform
allows them):

* resource limits: address space, CPU seconds, open files, no core dumps and a
  file-size limit of zero (the process cannot create or grow files);
* when started as root on Linux: own network namespace (``unshare --net``, set
  up by the caller), ``PR_SET_NO_NEW_PRIVS`` and a switch to an unprivileged
  user (default ``nobody``). If the switch fails, nothing is parsed.

This is process isolation with reduced privileges, **not** a complete sandbox:
there is no seccomp filter and no private filesystem view, so the parser can
still read world-readable host files if a parser bug were exploited.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Callable

PARSER_ISOLATION_VERSION = 2


def _apply_limits(seconds: float, memory_mb: int, max_fd: int) -> list[str]:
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
    if sys.platform.startswith("linux"):
        limit("RLIMIT_AS", max(64, memory_mb) * 1024 * 1024)
    return applied


def _drop_privileges(user: str) -> dict[str, Any]:
    if os.geteuid() != 0:
        return {"privileges": "unprivileged_caller", "uid": os.geteuid()}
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
        truncated = bool(indexed.get("truncated")) and indexed.get("status") == "limit_reached"
        emit({"index": item["index"], **indexed})


def _emit(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def main() -> None:
    """Protocol (one JSON object per line): isolation, one line per archive, ``done``."""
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

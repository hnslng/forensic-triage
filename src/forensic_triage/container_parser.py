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
from typing import Any

PARSER_ISOLATION_VERSION = 1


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


def run(request: dict[str, Any]) -> dict[str, Any]:
    from .container_inventory import ContainerLimits, index_opened_python_container

    started = time.monotonic()
    seconds = float(request["seconds"])
    deadline = started + seconds
    limits = ContainerLimits(**request["limits"])
    total = int(request.get("total_entries", 0))
    results: list[dict[str, Any]] = []
    truncated = False
    for item in request["items"]:
        if truncated or time.monotonic() >= deadline or total >= limits.max_total_entries:
            results.append({"index": item["index"], "skipped": True})
            truncated = True
            continue
        fd = int(item["fd"])
        indexed = index_opened_python_container(fd, str(item["format"]), limits, deadline, total)
        total += len(indexed.get("entries", []))
        truncated = bool(indexed.get("truncated"))
        results.append({"index": item["index"], **indexed})
    return {"ok": True, "results": results}


def main() -> None:
    try:
        request = json.loads(sys.stdin.read(1024 * 1024))
        fds = [int(item["fd"]) for item in request.get("items", [])]
        applied = _apply_limits(float(request["seconds"]), int(request.get("memory_mb", 512)), max(fds or [0]))
        privileges = _drop_privileges(str(request.get("user") or "nobody"))
        response = run(request)
        response["isolation"] = {"version": PARSER_ISOLATION_VERSION, "limits": applied, **privileges}
    except Exception as exc:  # report, never crash silently
        response = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
    sys.stdout.write(json.dumps(response, ensure_ascii=False))
    sys.stdout.flush()


if __name__ == "__main__":
    main()

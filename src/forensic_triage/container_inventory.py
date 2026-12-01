"""Bounded directory-only indexing for common archives and ISO images."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from itertools import chain
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

import pycdlib

from .classifier import classify
from .commands import run_command
from .evidence_access import ACCESS_LAYER_VERSION, EvidenceAccessError, EvidenceRoot
from .container_parser import PARSER_ISOLATION_VERSION
from . import parser_sandbox


SUPPORTED_CONTAINER_EXTENSIONS = {"zip": "zip", "iso": "iso", "7z": "7z", "rar": "rar"}
# The software could not search an archive (as opposed to a property of the evidence).
TECHNICAL_FAILURES = {"parser_failed", "parser_unavailable", "parser_resource_limit", "tool_unavailable",
                      "access_denied"}


@dataclass(frozen=True)
class ContainerLimits:
    seconds: float = 3.0
    max_containers: int = 50
    max_entries_per_container: int = 2_000
    max_total_entries: int = 10_000

    @classmethod
    def from_environment(cls) -> "ContainerLimits":
        limits = cls(
            seconds=float(os.environ.get("FORENSIC_TRIAGE_CONTAINER_INDEX_SECONDS", "3")),
            max_containers=int(os.environ.get("FORENSIC_TRIAGE_CONTAINER_MAX_FILES", "50")),
            max_entries_per_container=int(
                os.environ.get("FORENSIC_TRIAGE_CONTAINER_MAX_ENTRIES", "2000")
            ),
            max_total_entries=int(
                os.environ.get("FORENSIC_TRIAGE_CONTAINER_MAX_TOTAL_ENTRIES", "10000")
            ),
        )
        if (
            limits.seconds <= 0
            or limits.max_containers <= 0
            or limits.max_entries_per_container <= 0
            or limits.max_total_entries <= 0
        ):
            raise ValueError("Container-Index-Limits müssen größer als null sein.")
        return limits


def empty_catalog(status: str = "ok") -> dict[str, Any]:
    return {
        "version": 1,
        "status": status,
        "duration_seconds": 0.0,
        "containers_seen": 0,
        "containers_indexed": 0,
        "entries_indexed": 0,
        "truncated": False,
        "containers": [],
    }


def _safe_internal_path(value: object) -> str | None:
    text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
    text = text.replace("\\", "/").strip("/")
    parts = [part for part in text.split("/") if part not in {"", "."}]
    if not parts or ".." in parts:
        return None
    clean = "/".join(parts)
    return clean[:2_000] if len(clean) <= 2_000 else None


def _entry(path: str, kind: str, size: int | None = None, encrypted: bool = False) -> dict[str, Any]:
    extension, category = classify(path)
    return {
        "path": path,
        "kind": kind,
        "size": max(0, int(size or 0)),
        "size_known": size is not None,
        "extension": extension,
        "category": category if kind == "file" else "Ordner",
        "encrypted": bool(encrypted),
    }


def _limit_reached(entries: list[dict[str, Any]], limits: ContainerLimits, total: int) -> bool:
    return len(entries) >= limits.max_entries_per_container or total + len(entries) >= limits.max_total_entries


def _index_zip(source: Any, limits: ContainerLimits, deadline: float, total: int) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    encrypted = False
    truncated = False
    with zipfile.ZipFile(source) as archive:
        for item in archive.infolist():
            if time.monotonic() >= deadline or _limit_reached(entries, limits, total):
                truncated = True
                break
            internal = _safe_internal_path(item.filename)
            if internal is None:
                continue
            item_encrypted = bool(item.flag_bits & 0x1)
            encrypted = encrypted or item_encrypted
            entries.append(
                _entry(internal, "directory" if item.is_dir() else "file", item.file_size, item_encrypted)
            )
    return {
        "status": "limit_reached" if truncated else "ok",
        "encrypted": encrypted,
        "truncated": truncated,
        "entries": entries,
    }


def _iso_namespace(image: pycdlib.PyCdlib) -> tuple[str, str]:
    if image.has_joliet():
        return "joliet_path", "joliet"
    if image.has_rock_ridge():
        return "rr_path", "rock_ridge"
    if image.has_udf():
        return "udf_path", "udf"
    return "iso_path", "iso9660"


def _join_internal(directory: object, name: object) -> str | None:
    directory_text = _safe_internal_path(directory) or ""
    name_text = _safe_internal_path(name)
    if name_text is None:
        return None
    combined = f"{directory_text}/{name_text}" if directory_text else name_text
    # ISO9660 version suffixes are presentation noise, not part of the useful name.
    final = PurePosixPath(combined)
    clean_name = final.name.rsplit(";", 1)[0] if final.name.rsplit(";", 1)[-1].isdigit() else final.name
    return str(final.with_name(clean_name))


def _index_iso(source: Any, limits: ContainerLimits, deadline: float, total: int) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    truncated = False
    image = pycdlib.PyCdlib()
    opened = False
    namespace_name = "unknown"
    try:
        if hasattr(source, "read"):
            image.open_fp(source)
        else:
            image.open(str(source))
        opened = True
        namespace_key, namespace_name = _iso_namespace(image)
        for directory, dirnames, filenames in image.walk(**{namespace_key: "/"}):
            for name, kind in chain(
                ((item, "directory") for item in dirnames),
                ((item, "file") for item in filenames),
            ):
                if time.monotonic() >= deadline or _limit_reached(entries, limits, total):
                    truncated = True
                    break
                internal = _join_internal(directory, name)
                if internal is not None:
                    # Walking the directory records does not read or extract file payloads.
                    entries.append(_entry(internal, kind))
            if truncated:
                break
    finally:
        if opened:
            image.close()
    return {
        "status": "limit_reached" if truncated else "ok",
        "namespace": namespace_name,
        "encrypted": False,
        "truncated": truncated,
        "entries": entries,
    }


def parse_7zip_slt(
    output: str, max_entries: int, max_total_remaining: int,
) -> dict[str, Any]:
    """Parse machine-readable ``7z l -slt`` output without reading payloads."""
    entries: list[dict[str, Any]] = []
    encrypted = False
    truncated = False
    effective_limit = max(0, min(max_entries, max_total_remaining))
    in_entries = False
    record: dict[str, str] = {}

    def append_record() -> None:
        nonlocal encrypted, truncated
        if not record or "Path" not in record:
            return
        if len(entries) >= effective_limit:
            truncated = True
            return
        internal = _safe_internal_path(record["Path"])
        if internal is None:
            return
        attributes = record.get("Attributes", "").lstrip()
        kind = "directory" if record.get("Folder") == "+" or attributes.startswith("D") else "file"
        raw_size = record.get("Size", "")
        size = int(raw_size) if raw_size.isdigit() else None
        item_encrypted = record.get("Encrypted") == "+"
        encrypted = encrypted or item_encrypted
        entries.append(_entry(internal, kind, size, item_encrypted))

    for line in output.splitlines():
        if not in_entries:
            if line.strip() == "----------":
                in_entries = True
            continue
        if not line.strip():
            append_record()
            record = {}
            continue
        key, separator, value = line.partition(" = ")
        if separator:
            record[key] = value
    append_record()
    return {"entries": entries, "encrypted": encrypted, "truncated": truncated}


def _seven_zip_binary() -> str | None:
    return shutil.which("7zz") or shutil.which("7z")


def _fd_path(fd: int) -> str:
    """Path through which a child process re-reads exactly an inherited descriptor."""
    return f"/proc/self/fd/{fd}" if sys.platform.startswith("linux") else f"/dev/fd/{fd}"


def _seven_zip_command(binary: str, fd: int) -> list[str]:
    command = [binary, "l", "-slt", "-bd", "--", _fd_path(fd)]
    unshare = shutil.which("unshare")
    if sys.platform.startswith("linux") and unshare and os.geteuid() == 0:
        command = [unshare, "--net", "--", *command]
    return command


def _limit_external_parser() -> None:  # runs in the forked child before exec
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
        if sys.platform.startswith("linux"):
            memory = _parser_memory_mb() * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    except (ImportError, OSError, ValueError):
        pass


def _index_7zip_archive(
    fd: int, limits: ContainerLimits, deadline: float, total: int,
) -> dict[str, Any]:
    binary = _seven_zip_binary()
    if binary is None:
        return {
            "status": "tool_unavailable", "encrypted": False, "truncated": False,
            "entries": [], "error": "7z/7zz ist nicht installiert",
        }
    remaining = max(0.05, deadline - time.monotonic())
    try:
        completed = run_command(
            _seven_zip_command(binary, fd),
            check=False,
            capture_output=True,
            timeout=remaining,
            stdin=subprocess.DEVNULL,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"},
            pass_fds=(fd,),
            preexec_fn=_limit_external_parser,
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "limit_reached", "encrypted": False, "truncated": True,
            "entries": [], "error": "Zeitlimit beim Lesen des Archivverzeichnisses erreicht",
        }

    output = "\n".join(filter(None, [completed.stdout or "", completed.stderr or ""]))
    return interpret_7zip_output(completed.returncode, output, limits, total)


def interpret_7zip_output(returncode: int, output: str, limits: ContainerLimits, total: int) -> dict[str, Any]:
    """Map ``7z l -slt`` output to a container record (used in- and outside the sandbox)."""
    lowered = output.casefold()
    if "enter password" in lowered or "wrong password" in lowered or "encrypted archive" in lowered:
        return {
            "status": "encrypted_headers", "encrypted": True, "truncated": False,
            "entries": [], "error": "Archivnamen sind verschlüsselt; kein Passwortversuch",
        }
    if "missing volume" in lowered or "unexpected end of archive" in lowered:
        return {
            "status": "incomplete", "encrypted": False, "truncated": False,
            "entries": [], "error": "Archiv ist unvollständig oder ein Teilvolume fehlt",
        }
    if returncode not in {0, 1}:
        detail = next((line.strip() for line in output.splitlines() if line.strip()), "7z-Fehler")
        return {
            "status": "invalid_or_unsupported", "encrypted": False, "truncated": False,
            "entries": [], "error": detail[:300],
        }

    parsed = parse_7zip_slt(
        output,
        limits.max_entries_per_container,
        max(0, limits.max_total_entries - total),
    )
    parsed["status"] = (
        "limit_reached" if parsed["truncated"]
        else "incomplete" if returncode == 1
        else "ok"
    )
    if returncode == 1:
        parsed["error"] = "7z meldete eine Warnung; Verzeichnis möglicherweise unvollständig"
    return parsed


def _parser_memory_mb() -> int:
    try:
        return max(64, int(os.environ.get("FORENSIC_TRIAGE_PARSER_MEMORY_MB", "512")))
    except ValueError:
        return 512


def index_opened_python_container(fd: int, container_format: str, limits: ContainerLimits,
                                  deadline: float, total: int) -> dict[str, Any]:
    """Parse one ZIP/ISO from an inherited descriptor (runs in the parser process)."""
    try:
        with os.fdopen(os.dup(fd), "rb") as handle:
            if container_format == "zip":
                return _index_zip(handle, limits, deadline, total)
            if container_format == "iso":
                return _index_iso(handle, limits, deadline, total)
        return {"status": "invalid_or_unsupported", "encrypted": False, "truncated": False,
                "entries": [], "error": "Format nicht für den Parserprozess vorgesehen"}
    except MemoryError:
        return {"status": "parser_resource_limit", "encrypted": False, "truncated": True,
                "entries": [], "error": "Speicherlimit des Parserprozesses erreicht"}
    except Exception as exc:  # hostile input must only ever affect its own archive
        return {"status": "invalid_or_unsupported", "encrypted": False, "truncated": False,
                "entries": [], "error": f"{type(exc).__name__}: {exc}"[:300]}


def _seven_zip_in_process() -> bool:
    """7-Zip runs as a plain child process only when the scan worker itself is unprivileged."""
    return parser_sandbox.mode() == "unprivileged"


def _parser_command() -> list[str]:
    """Command of the parser process; inside the sandbox it runs as a dynamic, unprivileged user."""
    return [str(parser_sandbox.code_locations()["interpreter"]), "-s", "-m", "forensic_triage.container_parser"]


def _spawn_parser(items: list[tuple[int, int, str]], limits: ContainerLimits, seconds: float,
                  total: int, kind: str = "python") -> tuple[list[dict[str, Any]], bool, str]:
    """Run one parser process; return its protocol lines, a timeout flag and a start error."""
    request = {
        "kind": kind,
        "items": [{"index": index, "format": fmt} for index, _fd, fmt in items],
        "seconds": seconds, "total_entries": total, "memory_mb": _parser_memory_mb(),
        "limits": {"seconds": limits.seconds, "max_containers": limits.max_containers,
                   "max_entries_per_container": limits.max_entries_per_container,
                   "max_total_entries": limits.max_total_entries},
    }
    return parser_sandbox.run(kind, request, [fd for _index, fd, _fmt in items], seconds,
                              _parser_memory_mb(), command=_parser_command())


def _run_python_parser(items: list[tuple[int, int, str]], limits: ContainerLimits,
                       seconds: float, total: int, kind: str = "python") -> tuple[dict[int, dict[str, Any]], dict[str, Any]]:
    """Index archive descriptors in separate, restricted parser processes (``python``: ZIP/ISO,
    ``7zip``: 7z/RAR through 7-Zip).

    If a process dies on one archive, only that archive is marked as failed and
    a new process continues with the remaining ones within the same time budget.
    """
    results: dict[int, dict[str, Any]] = {}
    isolation: dict[str, Any] = {"started": False}
    pending = list(items)
    deadline = time.monotonic() + seconds
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            for index, _fd, _fmt in pending:
                results[index] = {"index": index, "skipped": True}
            break
        entries = sum(len(item.get("entries", [])) for item in results.values())
        messages, timed_out, start_error = _spawn_parser(pending, limits, remaining, total + entries, kind)
        started = next((m["isolation"] for m in messages if "isolation" in m), None)
        if started is None:
            fatal = next((m["fatal"] for m in messages if "fatal" in m), "")
            status = "limit_reached" if timed_out else "parser_unavailable" if start_error else "parser_failed"
            error = start_error or fatal or ("Zeitlimit des Parserprozesses erreicht" if timed_out
                                             else "Parserprozess ohne Ergebnis beendet")
            for index, _fd, _fmt in pending:
                results[index] = {"index": index, "status": status, "error": error, "entries": [],
                                  "truncated": timed_out}
            break
        isolation = {"started": True, **started}
        for message in messages:
            if "index" in message:
                results[int(message["index"])] = message
        pending = [item for item in pending if item[0] not in results]
        if not pending:
            break
        if timed_out:
            for index, _fd, _fmt in pending:
                results[index] = {"index": index, "status": "limit_reached", "entries": [], "truncated": True,
                                  "error": "Zeitlimit des Parserprozesses erreicht"}
            break
        failed = pending.pop(0)[0]  # the process died while working on this archive
        results[failed] = {"index": failed, "status": "parser_failed", "entries": [], "truncated": False,
                           "error": "Parserprozess bei diesem Archiv abgebrochen"}
    return results, isolation


def index_containers(
    root: Path,
    files: Iterable[dict[str, Any]],
    partition_slot: str,
    limits: ContainerLimits | None = None,
) -> dict[str, Any]:
    """Index only container directory metadata, with no extraction or recursion.

    Every container is opened through :class:`EvidenceRoot`: only regular files
    on the verified mount, never through a symlink, never outside the medium.
    ZIP/ISO are parsed and 7z/RAR are listed in separate parser processes. A root
    scan worker starts them only in the unprivileged systemd sandbox of
    :mod:`parser_sandbox`; if that is unavailable the archives are reported as
    ``parser_unavailable`` instead of being parsed as root
    (see docs/security-architecture.md).
    """
    selected_limits = limits or ContainerLimits.from_environment()
    result = empty_catalog()
    started = time.monotonic()
    deadline = started + selected_limits.seconds
    candidates: list[tuple[str, str]] = []
    for item in files:
        if item.get("object_type", "regular") != "regular":
            continue
        relative = str(item.get("path", ""))
        container_format = SUPPORTED_CONTAINER_EXTENSIONS.get(str(item.get("extension", "")).casefold())
        if container_format:
            candidates.append((relative, container_format))
    result["containers_seen"] = len(candidates)
    records: list[dict[str, Any]] = []
    opened: list[tuple[int, Any, str]] = []  # (record index, OpenedEvidenceFile, format)
    access_denied = 0
    with EvidenceRoot(root, partition_slot=partition_slot) as evidence:
        for relative, container_format in candidates:
            if time.monotonic() >= deadline or len(records) >= selected_limits.max_containers:
                result["status"] = "limit_reached"
                result["truncated"] = True
                break
            record: dict[str, Any] = {
                "id": f"{partition_slot}:{relative}", "path": relative, "partition_slot": partition_slot,
                "format": container_format, "status": "ok", "encrypted": False, "truncated": False,
                "entries": [],
            }
            records.append(record)
            try:
                handle = evidence.open_regular(relative)
            except EvidenceAccessError as exc:
                record.update(status="access_denied", **exc.as_record())
                access_denied += 1
                continue
            opened.append((len(records) - 1, handle, container_format))
        try:
            python_items = [(index, handle.fd, fmt) for index, handle, fmt in opened if fmt in {"zip", "iso"}]
            isolation: dict[str, Any] = {"started": False}
            if python_items:
                parsed, isolation = _run_python_parser(
                    python_items, selected_limits, max(0.05, deadline - time.monotonic()), 0,
                )
                for index, _fd, _fmt in python_items:
                    outcome = parsed.get(index)
                    if outcome is None:
                        records[index].update(status="parser_failed", error="Parserprozess ohne Ergebnis")
                    elif outcome.get("skipped"):
                        records[index].update(status="limit_reached", truncated=True,
                                              error="Containerlimit vor diesem Archiv erreicht")
                    else:
                        records[index].update({key: value for key, value in outcome.items() if key != "index"})
            total = sum(len(records[index].get("entries", [])) for index, _fd, _fmt in python_items)
            # Only the shared budget stops further archives (Alpha 90); a per-archive limit stays local.
            stop = total >= selected_limits.max_total_entries
            seven_items = [(index, handle.fd, fmt) for index, handle, fmt in opened if fmt not in {"zip", "iso"}]
            seven_isolation: dict[str, Any] = {"started": False}
            if seven_items and not _seven_zip_in_process() and not stop:
                # Root scan worker: 7-Zip only inside the sandbox, never with the worker's privileges.
                parsed, seven_isolation = _run_python_parser(
                    seven_items, selected_limits, max(0.05, deadline - time.monotonic()), total, kind="7zip",
                )
                for index, _fd, _fmt in seven_items:
                    outcome = parsed.get(index)
                    if outcome is None:
                        records[index].update(status="parser_failed", error="Parserprozess ohne Ergebnis")
                    elif outcome.get("skipped"):
                        records[index].update(status="limit_reached", truncated=True,
                                              error="Containerlimit vor diesem Archiv erreicht")
                    else:
                        records[index].update({key: value for key, value in outcome.items() if key != "index"})
                seven_items = []
            for index, _fd, _fmt in seven_items:
                # The caller itself is unprivileged (development, tests): list in a bounded child process.
                if stop or time.monotonic() >= deadline or total >= selected_limits.max_total_entries:
                    records[index].update(status="limit_reached", truncated=True,
                                          error="Containerlimit vor diesem Archiv erreicht")
                    stop = True
                    continue
                try:
                    indexed = _index_7zip_archive(_fd, selected_limits, deadline, total)
                except Exception as exc:  # one archive must not abort the others or the partition
                    indexed = {"status": "parser_failed", "entries": [], "truncated": False,
                               "error": f"{type(exc).__name__}: {exc}"[:300]}
                records[index].update(indexed)
                total += len(indexed.get("entries", []))
                stop = total >= selected_limits.max_total_entries
        finally:
            for _index, handle, _fmt in opened:
                handle.close()
    for record in records:
        record["entry_count"] = len(record["entries"])
        result["containers"].append(record)
        result["containers_indexed"] += 1
        result["entries_indexed"] += record["entry_count"]
        if record.get("truncated"):
            result["status"] = "limit_reached"
            result["truncated"] = True

    if any(record.get("status") in TECHNICAL_FAILURES for record in records):
        result["status"] = "incomplete"
    result["duration_seconds"] = round(time.monotonic() - started, 3)
    result["access_denied"] = access_denied
    result["security"] = {
        "access_layer_version": ACCESS_LAYER_VERSION,
        "symlinks_followed": False,
        "descriptor_based_open": True,
        "parser_isolation_version": PARSER_ISOLATION_VERSION,
        "python_parser": {key: value for key, value in isolation.items() if key != "error"} if python_items else {"started": False},
        "seven_zip_parser": {key: value for key, value in seven_isolation.items() if key != "error"}
        if any(fmt not in {"zip", "iso"} for _i, _h, fmt in opened) else {"started": False},
        # Since Alpha 90 7-Zip never runs with the scan worker's root privileges.
        "external_7zip_privileged": False,
    }
    result["policy"] = {
        "formats": ["zip", "iso", "7z", "rar"],
        "directory_metadata_only": True,
        "extract_files": False,
        "nested_containers": False,
        "seconds": selected_limits.seconds,
        "max_containers": selected_limits.max_containers,
        "max_entries_per_container": selected_limits.max_entries_per_container,
        "max_total_entries": selected_limits.max_total_entries,
    }
    return result


def merge_catalogs(catalogs: Iterable[dict[str, Any]]) -> dict[str, Any]:
    merged = empty_catalog()
    policies: list[dict[str, Any]] = []
    securities: list[dict[str, Any]] = []
    access_denied = 0
    for catalog in catalogs:
        if catalog.get("security"):
            securities.append(catalog["security"])
        access_denied += int(catalog.get("access_denied", 0))
        merged["containers"].extend(catalog.get("containers", []))
        merged["containers_seen"] += int(catalog.get("containers_seen", 0))
        merged["containers_indexed"] += int(catalog.get("containers_indexed", 0))
        merged["entries_indexed"] += int(catalog.get("entries_indexed", 0))
        merged["duration_seconds"] += float(catalog.get("duration_seconds", 0))
        if catalog.get("status") != "ok" and merged["status"] != "incomplete":
            merged["status"] = str(catalog.get("status"))
        merged["truncated"] = bool(merged["truncated"] or catalog.get("truncated"))
        if catalog.get("policy"):
            policies.append(catalog["policy"])
    merged["duration_seconds"] = round(float(merged["duration_seconds"]), 3)
    if securities:
        merged["access_denied"] = access_denied
        merged["security"] = {**securities[0],
                              "external_7zip_privileged": any(s.get("external_7zip_privileged") for s in securities),
                              "seven_zip_parser": next((s["seven_zip_parser"] for s in securities
                                                        if s.get("seven_zip_parser", {}).get("started")),
                                                       securities[0].get("seven_zip_parser", {"started": False})),
                              "python_parser": next((s["python_parser"] for s in securities
                                                     if s.get("python_parser", {}).get("started")),
                                                    securities[0].get("python_parser"))}
    if policies:
        merged["policy"] = policies[0]
    return merged


def archive_search_summary(catalog: dict[str, Any]) -> dict[str, Any]:
    """Which archives were seen but not (fully) searched, for quality and reports."""
    by_status: dict[str, int] = {}
    examples: list[dict[str, str]] = []
    for record in catalog.get("containers", []):
        status = str(record.get("status", "unknown"))
        if status == "ok":
            continue
        by_status[status] = by_status.get(status, 0) + 1
        if len(examples) < 20:
            examples.append({"path": str(record.get("path", "")), "status": status})
    skipped = max(0, int(catalog.get("containers_seen", 0)) - len(catalog.get("containers", [])))
    if skipped:
        by_status["not_reached"] = skipped
    return {"complete": not by_status, "containers_seen": int(catalog.get("containers_seen", 0)),
            "unsearched": sum(by_status.values()),
            "technical_failures": sum(count for status, count in by_status.items() if status in TECHNICAL_FAILURES),
            "by_status": by_status, "examples": examples}


def virtual_files(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    """Expose indexed container filenames to keyword and free-path search only."""
    result: list[dict[str, Any]] = []
    for container in catalog.get("containers", []):
        outer_path = str(container.get("path", ""))
        container_id = str(container.get("id", outer_path))
        container_format = str(container.get("format", "container")).upper()
        for item in container.get("entries", []):
            if item.get("kind") != "file":
                continue
            result.append({
                **item,
                "path": f"{outer_path} › {item.get('path', '')}",
                "source": "container_index",
                "container_format": container_format,
                "container_path": outer_path,
                "container_id": container_id,
            })
    return result


def archive_encryption_states(catalog: dict[str, Any]) -> dict[tuple[str, str], str]:
    """Shared classification for counters, filters and explorer annotations."""
    states: dict[tuple[str, str], str] = {}
    for container in catalog.get("containers", []):
        if str(container.get("format", "")).casefold() not in {"zip", "7z", "rar"}:
            continue
        key = (str(container.get("partition_slot", "")), str(container.get("path", "")))
        if container.get("encrypted"):
            states[key] = "encrypted"
        elif states.get(key) != "encrypted" and container.get("status") == "ok" and not container.get("truncated"):
            states[key] = "not_encrypted"
    return states


def archive_encryption_state(item: dict[str, Any], states: dict[tuple[str, str], str]) -> str | None:
    """Only classify outer archive files; nested names are not inspected."""
    if item.get("source") == "container_index" or str(item.get("category", "")).casefold() != "archive":
        return None
    key = (str(item.get("partition_slot", "")), str(item.get("path", "")))
    return states.get(key, "unknown")


def archive_encryption_summary(
    files: Iterable[dict[str, Any]], catalog: dict[str, Any],
) -> dict[str, int]:
    """Count archive encryption states without guessing about unsupported formats."""
    states = archive_encryption_states(catalog)
    archives = {
        (str(item.get("partition_slot", "")), str(item.get("path", ""))): state
        for item in files
        if (state := archive_encryption_state(item, states)) is not None
    }
    return {
        "total": len(archives),
        **{state: sum(value == state for value in archives.values())
           for state in ("encrypted", "not_encrypted", "unknown")},
    }

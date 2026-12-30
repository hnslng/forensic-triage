"""Process isolation and a hard wall-clock deadline for one media scan."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from . import helper_client, job_channel, privileged


class ScanProcessError(RuntimeError):
    """A scanner worker failed without taking down the web service."""


class ScanTimeoutError(ScanProcessError):
    """A scanner worker exceeded the configured overall deadline."""


class ScanIdentityError(ScanProcessError):
    """The worker refused or aborted the scan because the medium identity is not bound."""

    def __init__(self, response: dict[str, Any]) -> None:
        super().__init__(str(response.get("error") or "Datenträgeridentität hat sich geändert."))
        self.kind = str(response.get("kind") or "identity_mismatch")
        self.stage = response.get("stage")
        self.mismatches = response.get("mismatches") or []
        self.evidence_dir = response.get("evidence_dir")


def worker_command() -> list[str]:
    """Use a private mount namespace on Linux so worker mounts cannot leak."""
    base = [sys.executable, "-m", "forensic_triage.scan_worker"]
    return privileged.scan_worker_command(base)


def _stop_process_group(process: subprocess.Popen[str], grace_seconds: float = 1.0) -> bool:
    """Best-effort stop; a kernel D-state may only end after hardware returns."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    try:
        process.communicate(timeout=grace_seconds)
        return True
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return True
    try:
        process.communicate(timeout=grace_seconds)
        return True
    except subprocess.TimeoutExpired:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        return False


def run_isolated_scan(
    request: dict[str, Any],
    *,
    timeout_seconds: float,
    command_timeout_seconds: float,
    on_start: Callable[[subprocess.Popen[str]], None] | None = None,
    pass_fds: tuple[int, ...] = (),
) -> Path:
    """Run one complete scan outside the web process and enforce its deadline."""
    helper = helper_client.service_socket()
    if helper and request.get("scan_kind") == "block":
        return _run_helper_scan(helper, request, timeout_seconds=timeout_seconds,
                                command_timeout_seconds=command_timeout_seconds, on_start=on_start)
    environment = os.environ.copy()
    environment["FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS"] = str(command_timeout_seconds)
    process = subprocess.Popen(
        worker_command(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env=environment,
        # Inherited action locks stay held for as long as the worker lives.
        pass_fds=pass_fds,
    )
    if on_start is not None:
        on_start(process)
    try:
        stdout, stderr = process.communicate(
            json.dumps(request, ensure_ascii=False),
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        stopped = _stop_process_group(process)
        suffix = "" if stopped else " Der Kernel wartet weiterhin auf das Medium."
        raise ScanTimeoutError(
            f"Zeitlimit von {timeout_seconds:g} Sekunden überschritten.{suffix} "
            "Medium abziehen, neu verbinden und erst dann erneut versuchen."
        ) from exc

    response = _last_response(stdout)
    if response.get("ok") and process.returncode == 0:
        result_dir = Path(str(response.get("result_dir", "")))
        if not result_dir.is_dir():
            raise ScanProcessError("Scanner-Worker meldete kein vollständiges Ergebnisverzeichnis.")
        return result_dir
    raise _failure(response, stderr.strip())


def _last_response(stdout: str) -> dict[str, Any]:
    for line in reversed(stdout.splitlines()):
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict):
            return candidate
    return {}


def _failure(response: dict[str, Any], detail: str = "") -> ScanProcessError:
    """The error for a worker's answer that is not a success."""
    if response.get("timed_out"):
        return ScanTimeoutError(
            f"{response.get('error')} Medium abziehen, neu verbinden und erst dann erneut versuchen."
        )
    if response.get("identity_refused"):
        return ScanIdentityError(response)
    error = ScanProcessError(str(response.get("error") or detail or "Scanner-Worker fehlgeschlagen."))
    error.recovery_status = response.get("recovery_status")
    return error


STOP_SECONDS = 20.0
# Settings of the installation that the scan process may know (the broker checks the names again).
SCAN_SETTINGS = tuple("FORENSIC_TRIAGE_" + name for name in (
    "CHECKPOINT_RECORDS", "CHECKPOINT_SECONDS", "CONTAINER_INDEX_SECONDS", "CONTAINER_MAX_ENTRIES",
    "CONTAINER_MAX_FILES", "CONTAINER_MAX_TOTAL_ENTRIES", "MIN_FREE_MB", "PARSER_MEMORY_MB"))


def scan_settings(command_timeout_seconds: float) -> dict[str, str]:
    return {"FORENSIC_TRIAGE_COMMAND_TIMEOUT_SECONDS": str(command_timeout_seconds),
            **{name: os.environ[name] for name in SCAN_SETTINGS if os.environ.get(name)}}


def _run_helper_scan(helper: str, request: dict[str, Any], *, timeout_seconds: float, command_timeout_seconds: float,
                     on_start: Callable[[Any], None] | None) -> Path:
    """Sighting of a disk by the unprivileged scan process. There is no fallback to this process."""
    results_root = Path(request["results_root"])
    order = {key: value for key, value in request.items() if key not in ("results_root", "profile_path")}
    order.update(timeout_seconds=timeout_seconds, settings=scan_settings(command_timeout_seconds))
    try:
        job = helper_client.ScanJob(helper, order, results_root)
    except helper_client.HelperError as exc:
        if exc.code == "E_IDENTITY_CHANGED":
            raise ScanIdentityError({"error": str(exc), "stage": "helfer"}) from exc
        raise ScanProcessError(str(exc)) from exc
    except OSError as exc:
        raise ScanProcessError(f"Sichtung konnte nicht gestartet werden: {exc}") from exc
    if on_start is not None:
        on_start(job)
    timed_out = False
    try:
        response = job.wait(timeout_seconds + 5)
    except TimeoutError:
        timed_out, response = True, {}
        job.cancel()
    except (job_channel.ChannelError, OSError) as exc:
        response = {"ok": False, "stopped": True, "error": f"Sichtung unerwartet beendet: {exc}"}
    try:
        # Also after a failure: a partial inventory is kept, and technical evidence of a refusal too.
        result_dir = helper_client.finish(helper, job.job, results_root, STOP_SECONDS)
    except (helper_client.HelperError, OSError, ValueError) as exc:
        if timed_out:
            raise ScanTimeoutError(
                f"Zeitlimit von {timeout_seconds:g} Sekunden überschritten. Der Kernel wartet weiterhin auf das Medium. "
                "Medium abziehen, neu verbinden und erst dann erneut versuchen.") from exc
        raise ScanProcessError(f"Ergebnis der Sichtung konnte nicht übernommen werden: {exc}") from exc
    if timed_out or response.get("stopped"):
        raise ScanTimeoutError(
            (f"Zeitlimit von {timeout_seconds:g} Sekunden überschritten. " if timed_out else "Sichtung abgebrochen. ")
            + "Medium abziehen, neu verbinden und erst dann erneut versuchen.")
    if response.get("ok") is not True:
        if response.get("evidence_dir"):
            response["evidence_dir"] = str(result_dir) if result_dir else None
        raise _failure(response)
    if result_dir is None or result_dir.name != response.get("result"):
        raise ScanProcessError("Scanprozess meldete kein vollständiges Ergebnisverzeichnis.")
    return result_dir

"""The unprivileged scan process of one sighting (user ``triagebox-scan``, Alpha 92 AP8).

It reads names and metadata from the medium, evaluates them and writes the result directory below
``/job``. It has no device, no mount rights and no network. Everything that needs them is requested
from the scan broker over the socket on descriptor 0 (see ``scan_broker.py``).
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import traceback
from pathlib import Path
from typing import Any

from . import job_channel, medium_access
from .device import (
    DeviceRemovedError, ForeignMountError, IdentityInsufficientError, IdentityMismatchError, SafetyError,
)
from .layout import UnsupportedLayoutError
from .scan_worker import execute, failure_response

JOB_ROOT = Path("/job")


def raise_error(record: dict[str, Any]) -> None:
    """Raise what failed in the broker as the type the scan code knows."""
    kind, message = str(record.get("type")), str(record.get("message"))
    if kind in ("IdentityMismatchError", "DeviceRemovedError"):
        cls = DeviceRemovedError if kind == "DeviceRemovedError" else IdentityMismatchError
        raise cls(str(record.get("stage")), list(record.get("mismatches") or []), record.get("expected"),
                  record.get("observed"))
    if kind == "UnsupportedLayoutError":
        raise UnsupportedLayoutError(str(record.get("layout")), message)
    if kind == "TimeoutExpired":
        raise subprocess.TimeoutExpired(list(record.get("command") or []), float(record.get("timeout") or 0))
    if kind == "CalledProcessError":
        raise subprocess.CalledProcessError(int(record.get("code") or 1), list(record.get("command") or []),
                                            stderr=str(record.get("stderr") or ""))
    raise {"ForeignMountError": ForeignMountError, "IdentityInsufficientError": IdentityInsufficientError}.get(
        kind, SafetyError)(message)


class BoundMedium:
    """The broker's device binding, with the interface of ``device.DeviceBinding``."""

    def __init__(self, client: "BrokerClient", confirmed: dict[str, Any], anchor: str) -> None:
        self.client, self.confirmed, self.anchor_maj_min = client, confirmed, anchor

    def verify(self, stage: str, *, full: bool = False) -> None:
        self.client.call("verify", stage=stage, full=full)

    def verify_partition(self, partition_device: Path, start_sector: int | None) -> str:
        """The broker checked the node when it looked it up (``partition_path``)."""
        found = next((item["maj_min"] for item in self.confirmed.get("partitions", [])
                      if item.get("path") == str(partition_device) and item.get("start") in (None, start_sector)), None)
        if found is None:
            raise IdentityMismatchError(f"partition:{partition_device}", [
                {"field": "partition_path", "expected": None, "observed": str(partition_device)}], self.confirmed)
        return found

    def record(self) -> dict[str, Any]:
        return self.client.call("record")

    def close(self) -> None:
        pass


class BrokerClient:
    def __init__(self, connection: socket.socket) -> None:
        self.connection = connection
        self.starts: dict[str, int] = {}

    def _exchange(self, operation: str, fds: list[int], max_fds: int, values: dict[str, Any]) -> tuple[Any, list[int]]:
        job_channel.send(self.connection, {"op": operation, **values}, fds)
        reply, received = job_channel.receive(self.connection, limit=job_channel.HARD_LIMIT, max_fds=max_fds)
        if "error" in reply:
            job_channel.close_all(received)
            raise_error(reply["error"])
        return reply.get("value"), received

    def call(self, operation: str, **values: Any) -> Any:
        return self._exchange(operation, [], 0, values)[0]

    # -- what the scan code asks for (see medium_access)
    def inspect(self) -> dict[str, Any]:
        return self.call("inspect")

    def confirm(self) -> tuple[dict[str, Any], BoundMedium, dict[str, Any]]:
        found = self.call("confirm")
        return found["identity"], BoundMedium(self, found["identity"], found["anchor"]), found["strength"]

    def host_mounts(self) -> list[str]:
        return self.call("host_mounts")

    def direct_filesystem(self) -> str:
        return self.call("direct_filesystem")

    def sleuthkit(self, command: list[str]) -> str:
        offset = int(command[command.index("-o") + 1]) if "-o" in command else None
        return self.call("sleuthkit", tool=command[0], offset=offset)

    def partition_path(self, start_sector: int) -> Path:
        path = self.call("partition", start=start_sector)
        self.starts[path] = start_sector
        return Path(path)

    def mount(self, device: Path, extra_options: str) -> tuple[dict[str, Any], int]:
        info, fds = self._exchange("mount", [], 1, {"start": self.starts.get(str(device)), "extra": extra_options})
        if len(fds) != 1:
            job_channel.close_all(fds)
            raise SafetyError("Vermittler lieferte kein Dateisystem")
        return info, fds[0]

    def release(self) -> str:
        return self.call("release")

    def parse(self, kind: str, request: dict[str, Any], fds: list[int], seconds: float) -> tuple[list[dict[str, Any]], bool, str]:
        value = self._exchange("parse", fds, 0, {"kind": kind, "request": request, "seconds": seconds})[0]
        return value["messages"], value["timed_out"], value["error"]


def run_job(connection: socket.socket, root: Path = JOB_ROOT) -> dict[str, Any]:
    message, _fds = job_channel.receive(connection, limit=job_channel.HARD_LIMIT)
    request = {**message["job"], "results_root": str(root), "profile_path": str(root / "unused.yaml")}
    if request.get("scan_kind") != "block":
        raise ValueError("Dieser Prozess sichtet nur Datenträger.")
    medium_access.ACTIVE = BrokerClient(connection)
    try:
        return {"ok": True, "result": execute(request).name}
    except BaseException as exc:
        traceback.print_exc(file=sys.stderr)
        response = failure_response(exc)[0]
        if response.get("evidence_dir"):
            response["evidence_dir"] = Path(str(response["evidence_dir"])).name
        return response
    finally:
        medium_access.ACTIVE = None


def main() -> None:
    if os.geteuid() == 0:
        raise SystemExit("Die Sichtung läuft nie als root")
    connection = socket.socket(fileno=os.dup(0))
    job_channel.send(connection, {"op": "finished", "result": run_job(connection)})


if __name__ == "__main__":
    main()

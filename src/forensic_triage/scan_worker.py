"""Single-scan subprocess entry point.

The web service starts one of these processes per medium. Keeping all media I/O
inside this process lets the web service time it out without becoming the stuck
reader itself.
"""

from __future__ import annotations

import json
import subprocess
import sys
import traceback
from pathlib import Path
from typing import Any

from .device import ForeignMountError, IdentityInsufficientError, IdentityMismatchError
from .scanner import scan
from .recovery import OUTCOMES, recover
from .iphone import scan_iphone
from .android import scan_android


def execute(request: dict[str, Any]) -> Path:
    if request.get("scan_kind") == "recover":
        # Local work only: reconstruct an interrupted sighting from its checkpoints.
        result_dir = Path(request["result_dir"])
        outcome = recover(result_dir, str(request.get("reason", "worker_failed")))
        if outcome["status"] != "recovered":
            raise RecoveryRefused(outcome["status"], OUTCOMES.get(outcome["status"], outcome["status"]))
        return result_dir
    if request.get("scan_kind") == "iphone":
        return scan_iphone(request)
    if request.get("scan_kind") == "android":
        return scan_android(request)
    expected_identity = request.get("expected_identity")
    if not isinstance(expected_identity, dict) or not expected_identity.get("maj_min"):
        # A block scan is never run without a server-side identity snapshot.
        raise IdentityInsufficientError("Scanauftrag ohne erwartete Medienidentität abgelehnt.")
    return scan(
        Path(request["device"]),
        Path(request["profile_path"]),
        str(request["evidence"]),
        Path(request["results_root"]),
        mode=str(request.get("mode", "fast")),
        keywords=list(request.get("keywords") or []),
        profile_sources=list(request.get("profile_sources") or []),
        filetype_catalog=request.get("filetype_catalog"),
        crypto_rules=request.get("crypto_rules"),
        case_period=request.get("case_period"),
        expected_identity=expected_identity,
        registration=request.get("registration"),
        keep_work=request.get("registration") is not None,
    )


class RecoveryRefused(RuntimeError):
    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status


def main() -> None:
    try:
        request = json.load(sys.stdin)
        if not isinstance(request, dict):
            raise ValueError("Ungültiger Scanauftrag.")
        result_dir = execute(request)
        print(json.dumps({"ok": True, "result_dir": str(result_dir)}), flush=True)
    except (IdentityMismatchError, IdentityInsufficientError, ForeignMountError) as exc:
        traceback.print_exc(file=sys.stderr)
        print(json.dumps({
            "ok": False, "identity_refused": True,
            "kind": {IdentityMismatchError: "identity_mismatch", IdentityInsufficientError: "identity_insufficient",
                     ForeignMountError: "foreign_mount"}[type(exc)],
            "error": str(exc), "stage": getattr(exc, "stage", None),
            "mismatches": getattr(exc, "mismatches", None),
            "evidence_dir": getattr(exc, "result_dir", None),
        }, ensure_ascii=False), flush=True)
        raise SystemExit(3) from exc
    except RecoveryRefused as exc:
        print(json.dumps({"ok": False, "recovery_status": exc.status, "error": str(exc)}, ensure_ascii=False), flush=True)
        raise SystemExit(4) from exc
    except subprocess.TimeoutExpired as exc:
        traceback.print_exc(file=sys.stderr)
        print(json.dumps({
            "ok": False,
            "timed_out": True,
            "error": f"Gerätebefehl überschritt sein Zeitlimit von {exc.timeout:g} Sekunden.",
        }), flush=True)
        raise SystemExit(2) from exc
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        print(json.dumps({"ok": False, "error": str(exc)}), flush=True)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()

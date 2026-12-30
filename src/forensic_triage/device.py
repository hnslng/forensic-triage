"""Strict block-device identity, mount and read-only checks."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import medium_access, privileged


class SafetyError(RuntimeError):
    """Raised when a forensic safety invariant is not satisfied."""


def _run(*args: str) -> str:
    return privileged.inventory_query(list(args)).stdout


def inspect_device(device: Path) -> dict[str, Any]:
    if medium_access.ACTIVE is not None:
        return medium_access.ACTIVE.inspect()
    resolved = device.resolve()
    if not str(resolved).startswith("/dev/"):
        raise SafetyError(f"not a /dev path: {resolved}")
    data = json.loads(
        _run(
            "lsblk", "--json", "--bytes",
            "--output", "NAME,PATH,TYPE,TRAN,SIZE,VENDOR,MODEL,SERIAL,UUID,LABEL,RO,MOUNTPOINTS",
            str(resolved),
        )
    )
    devices = data.get("blockdevices", [])
    if len(devices) != 1:
        raise SafetyError(f"could not uniquely identify {resolved}")
    info = devices[0]
    if info.get("type") not in {"disk", "rom"}:
        raise SafetyError(f"target is not a whole removable medium: {resolved}")
    if info.get("tran") != "usb":
        raise SafetyError(f"target transport is not USB: {info.get('tran')!r}")

    def mounted(node: dict[str, Any]) -> list[str]:
        points = [point for point in (node.get("mountpoints") or []) if point]
        for child in node.get("children") or []:
            points.extend(mounted(child))
        return points

    mountpoints = mounted(info)
    if mountpoints:
        raise SafetyError(f"target or child partition is mounted: {mountpoints}")
    return info


def enforce_read_only(device: Path) -> None:
    if medium_access.ACTIVE is not None:
        raise SafetyError("Schreibschutz setzt nur der Scan-Vermittler nach bestätigter Identität")
    if os.geteuid() != 0:
        raise SafetyError("root privileges are required to set block-device read-only mode")
    state = privileged.set_block_readonly(device)
    if state != "1":
        raise SafetyError(f"read-only verification failed for {device}: {state!r}")


# ---------------------------------------------------------------------------
# Media identity (Alpha 87)
# ---------------------------------------------------------------------------

IDENTITY_VERSION = 1
IDENTITY_LSBLK_COLUMNS = "NAME,PATH,TYPE,TRAN,SIZE,VENDOR,MODEL,SERIAL,WWN,MAJ:MIN,PTTYPE,PTUUID,START"
# Fields that must be identical between the selected and the scanned medium.
IDENTITY_COMPARED_FIELDS = (
    "path", "type", "transport", "maj_min", "size", "vendor", "model", "serial", "wwn",
    "partition_table_type", "partition_table_uuid", "partitions", "sysfs_topology", "by_id",
    "diskseq", "boot_id",
)
IDENTITY_MESSAGE = "Datenträgeridentität hat sich geändert. Keine Inhaltsanalyse durchgeführt."


class IdentityMismatchError(SafetyError):
    """The medium at the device path is not the selected medium (or no longer bound)."""

    def __init__(self, stage: str, mismatches: list[dict[str, Any]], expected: dict[str, Any] | None = None,
                 observed: dict[str, Any] | None = None) -> None:
        super().__init__(f"{IDENTITY_MESSAGE} (Prüfpunkt: {stage})")
        self.stage = stage
        self.mismatches = mismatches
        self.expected = expected
        self.observed = observed


class DeviceRemovedError(IdentityMismatchError):
    """The bound medium disappeared; nothing else has taken its place."""


class IdentityInsufficientError(SafetyError):
    """No identity feature is strong enough to bind the inventory to one medium."""


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _by_id_links(resolved: Path) -> list[str]:
    directory = Path("/dev/disk/by-id")
    links: list[str] = []
    try:
        for entry in os.scandir(directory):
            try:
                if entry.is_symlink() and (directory / os.readlink(entry.path)).resolve() == resolved:
                    links.append(entry.name)
            except OSError:
                continue
    except OSError:
        return []
    return sorted(links)


def identity_snapshot(device: Path) -> dict[str, Any]:
    """Collect identity features of the medium currently behind ``device``.

    Uses one bounded ``lsblk`` call plus sysfs/devfs reads; no medium content is read.
    Absent features stay ``None``/empty; nothing is invented.
    """
    resolved = device.resolve()
    if not str(resolved).startswith("/dev/"):
        raise SafetyError(f"not a /dev path: {resolved}")
    data = json.loads(_run("lsblk", "--json", "--bytes", "--output", IDENTITY_LSBLK_COLUMNS, str(resolved)))
    nodes = data.get("blockdevices", [])
    if len(nodes) != 1:
        raise SafetyError(f"could not uniquely identify {resolved}")
    node = nodes[0]
    node_stat = os.stat(resolved)
    maj_min = f"{os.major(node_stat.st_rdev)}:{os.minor(node_stat.st_rdev)}"
    if str(node.get("maj:min") or "") != maj_min:
        raise IdentityMismatchError("snapshot", [{"field": "maj_min", "expected": node.get("maj:min"), "observed": maj_min}])
    sysfs = Path("/sys/dev/block") / maj_min
    topology = os.path.realpath(sysfs) if sysfs.exists() else None
    diskseq = _read_text(sysfs / "diskseq")

    def text(key: str) -> str:
        return str(node.get(key) or "").strip()

    partitions = [
        {"path": str(child.get("path") or ""), "maj_min": str(child.get("maj:min") or ""),
         "start": child.get("start"), "size": child.get("size")}
        for child in node.get("children") or []
    ]
    return {
        "identity_version": IDENTITY_VERSION,
        "path": str(resolved), "type": text("type"), "transport": text("tran"),
        "maj_min": maj_min, "size": int(node.get("size") or 0),
        "vendor": text("vendor"), "model": text("model"), "serial": text("serial"), "wwn": text("wwn"),
        "partition_table_type": text("pttype"), "partition_table_uuid": text("ptuuid"),
        "partitions": partitions, "sysfs_topology": topology, "by_id": _by_id_links(resolved),
        "diskseq": diskseq if diskseq and diskseq.isdecimal() else None,
        "boot_id": _read_text(Path("/proc/sys/kernel/random/boot_id")),
    }


def identity_strength(identity: dict[str, Any]) -> dict[str, Any]:
    """Classify how strongly an identity binds to exactly one physical medium."""
    serial = bool(str(identity.get("serial") or "").strip())
    instance = bool(identity.get("diskseq")) and bool(identity.get("boot_id"))
    if serial and instance:
        level, note = "strong", "Seriennummer und Kernel-Verbindungsinstanz (diskseq) bestätigt."
    elif instance:
        level, note = "instance_only", ("Keine Seriennummer gemeldet. Zuordnung nur über die aktuelle "
                                        "Kernel-Verbindungsinstanz, Größe und Partitionsstruktur.")
    elif serial:
        level, note = "serial_only", ("Kernel meldet keine Verbindungsinstanz (diskseq). Ab- und Wiederanstecken "
                                      "bzw. baugleiche Medien mit gleicher Seriennummer nicht unterscheidbar.")
    else:
        level, note = "insufficient", "Weder Seriennummer noch Kernel-Verbindungsinstanz verfügbar."
    return {"level": level, "serial_reported": serial, "instance_bound": instance, "note": note}


def compare_identity(expected: dict[str, Any], observed: dict[str, Any]) -> list[dict[str, Any]]:
    """Return all differing identity fields. No single field is trusted alone."""
    mismatches: list[dict[str, Any]] = []
    for field in IDENTITY_COMPARED_FIELDS:
        if field not in expected:
            continue
        if expected.get(field) != observed.get(field):
            mismatches.append({"field": field, "expected": expected.get(field), "observed": observed.get(field)})
    return mismatches


def require_matching_identity(stage: str, expected: dict[str, Any], observed: dict[str, Any]) -> None:
    mismatches = compare_identity(expected, observed)
    if mismatches:
        raise IdentityMismatchError(stage, mismatches, expected, observed)


class DeviceBinding:
    """Bind a whole scan to one kernel device instance.

    A descriptor on the disk node is held for the whole scan, so the kernel
    instance cannot silently be replaced by a new medium at the same path:
    every checkpoint compares the device number of the held descriptor, of the
    current path and the kernel connection sequence (diskseq). External tools
    (``mmls``, ``fsstat``, ``mount``) still re-open the path; the checkpoints
    before and after each of them narrow, but cannot fully close, that window.
    """

    def __init__(self, device: Path, confirmed: dict[str, Any]) -> None:
        self.device = Path(confirmed["path"])
        self.confirmed = confirmed
        self.checkpoints: list[dict[str, Any]] = []
        self._fd: int | None = os.open(self.device, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
        rdev = os.fstat(self._fd).st_rdev
        self.anchor_maj_min = f"{os.major(rdev)}:{os.minor(rdev)}"
        if self.anchor_maj_min != confirmed.get("maj_min"):
            self.close()
            raise IdentityMismatchError("binding", [{"field": "maj_min", "expected": confirmed.get("maj_min"),
                                                     "observed": self.anchor_maj_min}], confirmed)

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    def verify(self, stage: str, *, full: bool = False) -> None:
        """Cheap checkpoint (no external process unless ``full``)."""
        problems: list[dict[str, Any]] = []
        try:
            current = os.stat(self.device).st_rdev
            current_maj_min = f"{os.major(current)}:{os.minor(current)}"
        except OSError:
            current_maj_min = None
        if current_maj_min != self.anchor_maj_min:
            problems.append({"field": "maj_min", "expected": self.anchor_maj_min, "observed": current_maj_min})
        sysfs = Path("/sys/dev/block") / self.anchor_maj_min
        if self.confirmed.get("diskseq") is not None:
            observed_seq = _read_text(sysfs / "diskseq")
            if observed_seq != self.confirmed["diskseq"]:
                problems.append({"field": "diskseq", "expected": self.confirmed["diskseq"], "observed": observed_seq})
        if self.confirmed.get("sysfs_topology") is not None:
            topology = os.path.realpath(sysfs) if sysfs.exists() else None
            if topology != self.confirmed["sysfs_topology"]:
                problems.append({"field": "sysfs_topology", "expected": self.confirmed["sysfs_topology"], "observed": topology})
        if not problems and full:
            observed = identity_snapshot(self.device)
            problems = compare_identity(self.confirmed, observed)
        # Inventory checkpoints are frequent; only failing ones are listed individually.
        if not stage.startswith("checkpoint:") or problems:
            self.checkpoints.append({"stage": stage, "full": full, "ok": not problems})
        if problems:
            if all(item.get("observed") is None for item in problems):
                raise DeviceRemovedError(stage, problems, self.confirmed)
            raise IdentityMismatchError(stage, problems, self.confirmed)

    def verify_partition(self, partition_device: Path, start_sector: int | None) -> str:
        """Check that a partition node belongs to the bound disk; return its maj:min."""
        self.verify(f"partition:{partition_device}")
        info = os.stat(partition_device)
        part_maj_min = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        expected = {item["maj_min"]: item for item in self.confirmed.get("partitions", [])}
        problems = []
        if part_maj_min not in expected:
            problems.append({"field": "partition_maj_min", "expected": sorted(expected), "observed": part_maj_min})
        elif start_sector is not None and expected[part_maj_min].get("start") not in (None, start_sector):
            problems.append({"field": "partition_start", "expected": expected[part_maj_min].get("start"),
                             "observed": start_sector})
        parent = os.path.realpath(Path("/sys/dev/block") / part_maj_min / "..")
        if self.confirmed.get("sysfs_topology") and parent != self.confirmed["sysfs_topology"]:
            problems.append({"field": "partition_parent", "expected": self.confirmed["sysfs_topology"], "observed": parent})
        self.checkpoints.append({"stage": f"partition:{partition_device}", "full": False, "ok": not problems})
        if problems:
            raise IdentityMismatchError(f"partition:{partition_device}", problems, self.confirmed)
        return part_maj_min

    def record(self) -> dict[str, Any]:
        return {"anchor_maj_min": self.anchor_maj_min, "checkpoints": list(self.checkpoints)}


def confirm_identity(device: Path, expected: dict[str, Any]) -> tuple[dict[str, Any], DeviceBinding, dict[str, Any]]:
    """Worker-side identity protocol before any content-level access.

    1. snapshot the medium now behind the path and compare with ``expected``;
    2. refuse media without any binding feature;
    3. set and verify the block-device read-only flag;
    4. snapshot again and compare (catches a swap between check and setro);
    5. hold a descriptor on that exact kernel instance for later checkpoints.
    """
    if medium_access.ACTIVE is not None:
        return medium_access.ACTIVE.confirm()
    first = identity_snapshot(device)
    require_matching_identity("vor_schreibschutz", expected, first)
    strength = identity_strength(first)
    if strength["level"] == "insufficient":
        raise IdentityInsufficientError(
            "Medienidentität nicht ausreichend bestimmbar (keine Seriennummer, keine Kernel-Verbindungsinstanz). "
            "Keine Inhaltsanalyse durchgeführt."
        )
    enforce_read_only(Path(first["path"]))
    second = identity_snapshot(device)
    require_matching_identity("nach_schreibschutz", first, second)
    binding = DeviceBinding(device, second)
    return second, binding, strength


class ForeignMountError(SafetyError):
    """Another mount of the medium appeared outside the scan's private namespace."""


def host_mounts_for(maj_mins: set[str], mountinfo: Path = Path("/proc/1/mountinfo")) -> list[str]:
    """Mounts of the given devices in the *host* namespace (e.g. a desktop automounter).

    The scan worker runs in a private mount namespace and cannot see new host
    mounts through ``lsblk``; PID 1's mountinfo shows them. Unreadable → [] and
    the caller documents that the check was unavailable.
    """
    if medium_access.ACTIVE is not None:
        return medium_access.ACTIVE.host_mounts()
    found: list[str] = []
    try:
        lines = mountinfo.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return found
    for line in lines:
        fields = line.split()
        if len(fields) > 4 and fields[2] in maj_mins:
            found.append(fields[4])
    return found

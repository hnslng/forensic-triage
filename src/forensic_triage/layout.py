"""Is there a filesystem directly on a disk that has no partition table?

Only called for media on which the kernel sees no partition table. The answer is
deliberately conservative: a filesystem is accepted only if ``blkid`` reports
exactly one supported filesystem, no partition table signature of any kind is
present and TSK agrees on the filesystem family. Everything else (damaged table,
ambiguous signatures, unknown or empty content) is refused. Only reads.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import medium_access, privileged
from .device import SafetyError

# blkid type -> prefixes of the TSK "File System Type" that confirm it
DIRECT_FILESYSTEMS = {
    "vfat": ("fat",), "exfat": ("exfat",), "ntfs": ("ntfs",),
    "ext2": ("ext",), "ext3": ("ext",), "ext4": ("ext",),
}
DIRECT_SLOT = "VOL"


class UnsupportedLayoutError(SafetyError):
    """The medium layout cannot be interpreted reliably."""

    def __init__(self, layout: str, message: str) -> None:
        super().__init__(message)
        self.layout = layout


def _read_at(device: Path, offset: int, length: int) -> bytes:
    with open(device, "rb", buffering=0) as handle:
        handle.seek(offset)
        return handle.read(length)


def gpt_signature_present(device: Path) -> bool:
    """A primary or backup GPT header means the disk was partitioned (possibly damaged)."""
    with open(device, "rb", buffering=0) as handle:
        size = handle.seek(0, os.SEEK_END)
    for sector in (512, 4096):
        offsets = [sector]
        if size >= 2 * sector:
            offsets.append(size - sector)
        if any(_read_at(device, offset, 8) == b"EFI PART" for offset in offsets):
            return True
    return False


def probe_signatures(device: Path) -> dict[str, Any]:
    """Low-level ``blkid`` probe of the whole disk (no cache, no udev database)."""
    try:
        completed = privileged.probe_signatures(device)
    except OSError as exc:
        raise UnsupportedLayoutError("unknown", f"Dateisystemprüfung nicht möglich: {exc}") from exc
    values = dict(line.split("=", 1) for line in (completed.stdout or "").splitlines() if "=" in line)
    return {"exit": completed.returncode, "type": values.get("TYPE", ""),
            "partition_table": values.get("PTTYPE", ""), "usage": values.get("USAGE", "")}


def direct_filesystem(device: Path) -> str:
    """Return the blkid filesystem type of a partitionless disk or raise."""
    if medium_access.ACTIVE is not None:
        return medium_access.ACTIVE.direct_filesystem()
    found = probe_signatures(device)
    if found["exit"] == 8:
        raise UnsupportedLayoutError("ambiguous", "Widersprüchliche Signaturen auf dem Datenträger; keine sichere Interpretation.")
    if found["partition_table"] or gpt_signature_present(device):
        raise UnsupportedLayoutError(
            "damaged_partition_table",
            "Partitionstabelle vorhanden, aber vom Kernel nicht verwertbar (möglicherweise beschädigt).")
    if found["exit"] == 2 or not found["type"]:
        raise UnsupportedLayoutError(
            "unknown", "Weder Partitionstabelle noch Dateisystem erkennbar (leer, beschädigt oder unbekannt).")
    if found["exit"] != 0:
        raise UnsupportedLayoutError("unknown", f"Dateisystemprüfung fehlgeschlagen (blkid {found['exit']}).")
    if found["type"] not in DIRECT_FILESYSTEMS:
        raise UnsupportedLayoutError(
            "unsupported_filesystem",
            f"Dateisystem {found['type'][:30]} ohne Partitionstabelle wird nicht unterstützt.")
    return found["type"]


def confirm_tsk_type(blkid_type: str, tsk_type: str) -> None:
    if not tsk_type.casefold().startswith(DIRECT_FILESYSTEMS[blkid_type]):
        raise UnsupportedLayoutError(
            "ambiguous", f"Dateisystemerkennung widersprüchlich (blkid: {blkid_type}, TSK: {tsk_type[:30]}).")

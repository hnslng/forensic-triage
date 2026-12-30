"""How the running process reaches the examined medium.

``ACTIVE`` is ``None`` where the process acts itself (development, tests, command line). In the scan
process of an installed TRIAGE//BOX it is the client of the scan broker: the process has no device and
no mount rights, every access goes through the broker's fixed operations (see docs/scan-service.md).
"""

from __future__ import annotations

from typing import Any

ACTIVE: Any = None

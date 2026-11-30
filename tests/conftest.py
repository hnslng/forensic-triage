"""Tests never see the configuration or the locks of an installed system.

The updater runs this suite on the device while it holds the real update lock and
with the service configuration in its environment.
"""
import os

import pytest


@pytest.fixture(autouse=True)
def isolated_system_state(monkeypatch, tmp_path_factory):
    for name in [key for key in os.environ if key.startswith("FORENSIC_TRIAGE_")]:
        monkeypatch.delenv(name)
    private = tmp_path_factory.mktemp("system-state")
    monkeypatch.setenv("FORENSIC_TRIAGE_UPDATE_LOCK_FILE", str(private / "update.lock"))

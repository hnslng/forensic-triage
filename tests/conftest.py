"""Tests never see the configuration or the locks of an installed system.

The updater runs this suite on the device while it holds the real update lock and
with the service configuration in its environment.
"""
import os

import pytest

from forensic_triage import privileged, web


@pytest.fixture(autouse=True)
def isolated_system_state(monkeypatch, tmp_path_factory):
    for name in [key for key in os.environ if key.startswith("FORENSIC_TRIAGE_")]:
        monkeypatch.delenv(name)
    # Unprivileged test runs may parse archives in a plain child process only through this
    # explicit switch (Alpha 91: never silently unprotected). Root runs use the real sandbox.
    monkeypatch.setenv("FORENSIC_TRIAGE_PARSER_SANDBOX", "unsandboxed-test-only")
    # A real adb would leave a server running as root after the installation; it keeps phones away
    # from the phone service (found in Alpha 92).
    real = privileged.run_command

    def without_phones(args, **kwargs):
        if args[0] in privileged.MOBILE_TOOLS:
            raise FileNotFoundError(f"{args[0]}: in Tests gesperrt")
        return real(args, **kwargs)
    monkeypatch.setattr(privileged, "run_command", without_phones)
    private = tmp_path_factory.mktemp("system-state")
    monkeypatch.setattr(web, "UPDATER_LOCK_FILE", private / "update.lock")

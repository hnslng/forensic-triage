import subprocess
from importlib.resources import files as package_files
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("script", [
    "scripts/install_debian.sh",
    "scripts/bootstrap_pi.sh",
    "scripts/configure_pi_network.sh",
    "scripts/apply_pi_firewall.sh",
    "scripts/update_triagebox.sh",
])
def test_installation_shell_scripts_have_valid_syntax(script: str) -> None:
    subprocess.run(["bash", "-n", str(ROOT / script)], check=True)


def test_pi_network_template_uses_documented_development_values() -> None:
    template = (ROOT / "deploy/pi-network.env.example").read_text(encoding="utf-8")
    assert "TRIAGEBOX_WIFI_SSID=TRIAGEBOX" in template
    assert "TRIAGEBOX_WIFI_PASSWORD=triagebox123" in template
    assert "DEVELOPMENT PASSWORD ONLY" in template


def test_wifi_password_is_not_passed_to_web_service() -> None:
    web_environment = (ROOT / "deploy/triage.env.example").read_text(encoding="utf-8")
    web_service = (ROOT / "deploy/forensic-triage-web.service.in").read_text(encoding="utf-8")
    assert "TRIAGEBOX_WIFI_PASSWORD" not in web_environment
    assert "pi-network.env" not in web_service


def test_web_assets_follow_current_release() -> None:
    environment = (ROOT / "deploy/triage.env.example").read_text(encoding="utf-8")
    web_service = (ROOT / "deploy/forensic-triage-web.service.in").read_text(encoding="utf-8")
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    assert "FORENSIC_TRIAGE_WEB_ROOT=@RUNTIME_ROOT@/web" in environment
    assert "--web-root=@RUNTIME_ROOT@/web" in web_service
    assert 's|@RUNTIME_ROOT@|$RUNTIME_LINK|g' in installer


def test_public_bootstrap_targets_expected_repository() -> None:
    bootstrap = (ROOT / "scripts/bootstrap_pi.sh").read_text(encoding="utf-8")
    assert "https://github.com/hnslng/forensic-triage.git" in bootstrap
    assert 'exec "$INSTALL_ROOT/scripts/install_debian.sh" --pi' in bootstrap


def test_debian_installer_includes_archive_directory_tool() -> None:
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    assert "7zip nginx" in installer


def test_debian_installer_includes_iphone_usb_tools() -> None:
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    for package in ("usbmuxd", "libimobiledevice-utils", "ideviceinstaller", "ifuse"):
        assert package in installer
    environment = (ROOT / "deploy/triage.env.example").read_text(encoding="utf-8")
    assert "FORENSIC_TRIAGE_IPHONE_PAIR_TIMEOUT_SECONDS=45" in environment
    assert "FORENSIC_TRIAGE_IPHONE_MAX_FILES=20000" in environment
    assert "FORENSIC_TRIAGE_IPHONE_FILE_SECONDS=15" in environment
    assert "FORENSIC_TRIAGE_IPHONE_FILE_MAX_FILES=2000" in environment


def test_debian_installer_includes_android_collector() -> None:
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    assert " adb)" in installer
    assert 'usermod -a -G plugdev "$INSTALL_OWNER"' in installer


def test_installed_package_contains_default_iphone_rules() -> None:
    rules = package_files("forensic_triage").joinpath("data/iphone-triage.json")
    assert rules.is_file()
    assert '"app_rules"' in rules.read_text(encoding="utf-8")


def test_install_and_update_enable_bounded_persistent_journal() -> None:
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    updater = (ROOT / "scripts/update_triagebox.sh").read_text(encoding="utf-8")
    journal = (ROOT / "deploy/forensic-triage-journald.conf").read_text(encoding="utf-8")
    assert "Storage=persistent" in journal
    assert "SystemMaxUse=64M" in journal
    assert "MaxRetentionSec=14day" in journal
    assert "forensic-triage-journald.conf" in installer
    assert "forensic-triage-journald.conf" in updater
    assert "journalctl --flush" in installer
    assert "journalctl --flush" in updater


def test_manual_install_switches_runtime_link_to_tested_checkout() -> None:
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    assert 'ln -sfn "$PROJECT_ROOT" "$RUNTIME_LINK"' in installer
    assert '[[ -e "$RUNTIME_LINK" && ! -L "$RUNTIME_LINK" ]]' in installer


def test_pi_installer_configures_port_free_local_url() -> None:
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    network_script = (ROOT / "scripts/configure_pi_network.sh").read_text(encoding="utf-8")
    nginx_template = (ROOT / "deploy/forensic-triage-nginx.conf.in").read_text(encoding="utf-8")
    assert "nginx.service" in installer
    assert "http://${TRIAGEBOX_HOSTNAME:-triagebox}.local/" in installer
    assert "FORENSIC_TRIAGE_WEB_HOST=127.0.0.1" in network_script
    assert "proxy_pass http://127.0.0.1:@WEB_PORT@" in nginx_template
    assert "allow 10.0.0.0/8" in nginx_template
    assert "allow 172.16.0.0/12" in nginx_template
    assert "allow 192.168.0.0/16" in nginx_template
    assert "listen [::]" not in nginx_template


def test_deliberate_update_uses_release_tags_and_atomic_runtime_link() -> None:
    updater_path = ROOT / "scripts/update_triagebox.sh"
    updater = updater_path.read_text(encoding="utf-8")
    assert updater_path.stat().st_mode & 0o111
    assert "tag --list 'v[0-9]*'" in updater
    assert "-C \"$UPDATE_GIT_ROOT\" worktree add --detach" in updater
    assert 'mv -Tf "${RUNTIME_LINK}.next" "$RUNTIME_LINK"' in updater
    assert '"${TRANSACTION[@]}" recover --live --lock-held' in updater
    assert "forensic-triage-nginx.conf.in" in updater
    assert "systemctl daemon-reload" in updater
    assert "compare_release_to_installed" in updater
    assert "target_relation <= 0" in updater


def test_deliberate_update_accepts_linked_git_worktree_releases() -> None:
    updater = (ROOT / "scripts/update_triagebox.sh").read_text(encoding="utf-8")
    assert "rev-parse --is-inside-work-tree" in updater
    assert '! -d "$CURRENT_ROOT/.git"' not in updater


def test_update_timer_checks_only_and_never_installs() -> None:
    timer = (ROOT / "deploy/forensic-triage-update-check.timer").read_text(encoding="utf-8")
    assert "OnUnitActiveSec=1d" in timer
    assert "forensic-triage-update@check.service" in timer
    assert "forensic-triage-update@install.service" not in timer


def test_installer_and_proxy_enable_bounded_signed_offline_updates() -> None:
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    updater = (ROOT / "scripts/update_triagebox.sh").read_text(encoding="utf-8")
    nginx = (ROOT / "deploy/forensic-triage-nginx.conf.in").read_text(encoding="utf-8")
    environment = (ROOT / "deploy/triage.env.example").read_text(encoding="utf-8")
    allowed = (ROOT / "deploy/offline-update-allowed-signers").read_text(encoding="utf-8")
    assert "openssh-client" in installer
    assert "prepare_offline_update.py" in updater
    assert "--no-index --no-deps --no-build-isolation" in updater
    assert "forensic-triage-update@offline.service" not in (ROOT / "deploy/forensic-triage-update-check.timer").read_text()
    assert "client_max_body_size 256m" in nginx
    assert "FORENSIC_TRIAGE_OFFLINE_UPDATE_MAX_BYTES=268435456" in environment
    assert allowed.startswith("triagebox-updates ssh-ed25519 ")
    assert "PRIVATE" not in allowed


def test_alpha87_web_unlock_is_installed_without_default_credentials() -> None:
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    installer = (ROOT / "scripts/install_debian.sh").read_text(encoding="utf-8")
    environment = (ROOT / "deploy/triage.env.example").read_text(encoding="utf-8")
    assert 'forensic-triage-web-passphrase = "forensic_triage.web_auth:passphrase_cli"' in project
    assert "forensic-triage-web-passphrase" in installer and "--status" in installer
    assert "FORENSIC_TRIAGE_WEB_AUTH_FILE=/etc/forensic-triage/web-auth.json" in environment
    assert "PASSPHRASE=" not in environment.upper().replace("WEB_PASSPHRASE", "")
    tracked = [path for path in ROOT.rglob("web-auth*.json") if ".venv" not in path.parts]
    assert tracked == []


def test_alpha92_web_service_has_no_rights() -> None:
    service = (ROOT / "deploy/forensic-triage-web.service.in").read_text(encoding="utf-8")
    directives = [line for line in service.splitlines() if line and not line.startswith("#")]
    for wanted in ("User=triagebox-web", "Group=triagebox-web", "SupplementaryGroups=triagebox-scan",
                   "CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=true", "DevicePolicy=closed",
                   "RestrictNamespaces=true", "SystemCallFilter=@system-service"):
        assert wanted in directives, wanted
    assert not any(line.startswith("DeviceAllow=") for line in directives)
    # As root run: writing to disk, the preparation, and the removal of its udev rule.
    assert [line.split("=")[1].split("/")[0] for line in directives if line.startswith("Exec") and "+" in line[:20]] \
        == ["-+", "+", "-+"]


def test_alpha87_service_hardening_and_unlock_rate_limit() -> None:
    service = (ROOT / "deploy/forensic-triage-web.service.in").read_text(encoding="utf-8")
    nginx = (ROOT / "deploy/forensic-triage-nginx.conf.in").read_text(encoding="utf-8")
    for directive in ("NoNewPrivileges=true", "PrivateTmp=true", "RestrictSUIDSGID=true",
                      "ProtectKernelModules=true", "RestrictAddressFamilies=", "UMask=0027", "PrivateMounts=true"):
        assert directive in service
    assert "limit_req_zone $binary_remote_addr zone=triagebox_unlock" in nginx
    assert "location = /api/auth/login" in nginx and "limit_req_status 429" in nginx
    assert "server_tokens off" in nginx
    assert nginx.count("proxy_set_header Host $http_host;") == 2 and "Host $host;" not in nginx
    assert "X-Forwarded-Host" not in nginx

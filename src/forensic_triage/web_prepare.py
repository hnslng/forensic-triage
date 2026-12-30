"""Root part of the start of the unprivileged web service (Alpha 92 AP9).

``ExecStartPre`` of the web unit runs this file as root before every start. It gives the service exactly
what it needs and nothing more:

* its data directories (cases, results, settings, upload spool) belong to it, including everything that an
  older release running as root has put there in the meantime;
* it may read the passphrase verifier, but not the configuration next to it;
* it may take the activity lock, but not replace it;
* desktop automounters are told to leave USB media alone.

Then it checks, with the rights of the service, that all of this is really accessible. If not, the service
does not start and the journal names the directory in the way. Every step may be repeated; nothing is done
to file contents. Files are changed through descriptors, links are never followed below a directory that
somebody else controls.

Standard library only (plus ``safe_paths.py`` next to it), started with ``python3 -I``.
"""

from __future__ import annotations

import os
import pwd
import stat
import subprocess
import sys
from typing import Callable, Mapping

# Appended, not inserted: a module of this package must never shadow one of the standard library.
sys.path.append(os.path.dirname(os.path.realpath(__file__)))
import safe_paths  # noqa: E402

USER = "triagebox-web"
DEFAULT_GUARD = "/run/forensic-triage-update-requested"
DEFAULT_AUTH = "/etc/forensic-triage/web-auth.json"
JOURNAL = "/var/lib/forensic-triage/update-transaction/journal.json"
ACCOUNT_MARK = "/var/lib/triagebox-web"
MARK_TEXT = """Dem Benutzer triagebox-web gehoeren Falldaten dieses Geraets. Solange das so ist, darf er nicht
geloescht werden: Seine Nummer koennte sonst ein anderer Benutzer bekommen, der die Falldaten dann lesen kann.
"""
ACTIVITY_LOCK = "activity.lock"
UDEV_RULE = "/run/udev/rules.d/70-triagebox-media.rules"
UDEV_TEXT = """# TRIAGE//BOX (web_prepare.py): desktop automounters must not touch USB media.
ACTION!="remove", SUBSYSTEM=="block", SUBSYSTEMS=="usb", ENV{UDISKS_IGNORE}="1", ENV{UDISKS_AUTO}="0"
"""
# Never handed over, whatever the configuration says, and nothing above or directly at them either.
SYSTEM = ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr",
          "/var/lib/forensic-triage", "/var/lib/triagebox-jobs", "/var/lib/triagebox-mobile", "/var/lib/triagebox-web",
          "/var/lib/dpkg", "/var/lib/systemd", "/var/log")


class PrepareError(RuntimeError):
    pass


def say(text: str) -> None:
    print(text, flush=True)


def data_directories(environment: Mapping[str, str], release: str) -> list[str]:
    """Directories of the service. Same defaults as in ``web.py``; the last part never comes from a request."""
    cases = environment.get("FORENSIC_TRIAGE_CASEFILES_ROOT", "").strip() or f"{release}/casefiles"
    wanted = [cases, environment.get("FORENSIC_TRIAGE_RESULTS_ROOT", "").strip() or f"{release}/results",
              environment.get("FORENSIC_TRIAGE_SETTINGS_ROOT", "").strip() or f"{os.path.dirname(cases)}/settings",
              os.path.dirname(str(safe_paths.offline_package_path(environment.get("FORENSIC_TRIAGE_OFFLINE_UPDATE_FILE"))))]
    found: list[str] = []
    for path in wanted:
        clean = os.path.normpath(path)
        if clean not in found:
            found.append(clean)
    return found


def refuse_system_path(path: str, release: str) -> None:
    """A wrong setting must not give the service a part of the system or of the program."""
    real = os.path.realpath(path)
    for candidate in {path, real}:
        if not candidate.startswith("/") or candidate.count("/") < 2 or \
                any(candidate == item or candidate.startswith(item + "/") or item.startswith(candidate + "/")
                    for item in SYSTEM) or os.path.realpath(release).startswith(candidate + "/") or \
                candidate == os.path.realpath(release):
            raise PrepareError(f"Datenverzeichnis ist nicht zulässig: {path[:120]}")


class Owner:
    """Hands trees over to one user."""

    def __init__(self, uid: int, gid: int) -> None:
        self.uid, self.gid = uid, gid
        self.changed = 0

    def _give(self, descriptor: int, info: os.stat_result) -> None:
        if (info.st_uid, info.st_gid) != (self.uid, self.gid):
            os.fchown(descriptor, self.uid, self.gid)
            self.changed += 1

    def tree(self, folder: int, device: int) -> None:
        """Everything below the open directory *folder* on the same file system; links stay what they are."""
        with os.scandir(folder) as entries:
            names = [entry.name for entry in entries]
        for name in names:
            info = os.stat(name, dir_fd=folder, follow_symlinks=False)
            if info.st_dev != device or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                continue
            own = (info.st_uid, info.st_gid) == (self.uid, self.gid)
            if stat.S_ISREG(info.st_mode):
                if own:
                    continue
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            else:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            descriptor = os.open(name, flags, dir_fd=folder)
            try:
                opened = os.fstat(descriptor)
                if stat.S_ISDIR(opened.st_mode):
                    self.tree(descriptor, device)
                elif not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                    # A second name could lie anywhere on this file system.
                    say(f"übersprungen (mehrere Namen oder kein Dateiobjekt): {name[:80]!r}")
                    continue
                self._give(descriptor, opened)
            finally:
                os.close(descriptor)


def make_missing(path: str) -> None:
    """Create the directory with parents that belong to root. Links are followed only below root."""
    missing: list[str] = []
    current = path
    while True:
        try:
            folder, _trusted = safe_paths.open_directory(current)
            break
        except FileNotFoundError:
            missing.append(os.path.basename(current))
            current = os.path.dirname(current)
    try:
        while missing:
            name = missing.pop()
            os.mkdir(name, 0o755, dir_fd=folder)
            following = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
            os.close(folder)
            folder = following
            os.fchmod(folder, 0o755 if missing else 0o750)
    finally:
        os.close(folder)


def open_way(path: str, gid: int) -> None:
    """Older releases created missing parents as root, closed for everybody else. The service gets passage."""
    current = os.path.dirname(os.path.realpath(path))
    while current != "/":
        folder, trusted = safe_paths.open_directory(current)
        try:
            info = os.fstat(folder)
            if trusted and info.st_uid == 0 and info.st_gid == 0 and not info.st_mode & 0o001 and \
                    not any(current == item or current.startswith(item + "/") for item in SYSTEM):
                os.fchown(folder, 0, gid)
                os.fchmod(folder, stat.S_IMODE(info.st_mode) & ~0o020 | 0o010)
                say(f"Durchgang für den Webdienst erlaubt: {current}")
        finally:
            os.close(folder)
        current = os.path.dirname(current)


def hand_over(path: str, uid: int, gid: int, going_back: Callable[[], bool]) -> int:
    folder, _trusted = safe_paths.open_directory(path)
    try:
        info = os.fstat(folder)
        owner = Owner(uid, gid)
        try:
            owner.tree(folder, info.st_dev)
            if going_back():
                raise PrepareError("Ein Update wird gerade zurückgenommen")
            owner._give(folder, info)
        except PermissionError as exc:
            # File systems without owners (exFAT, some network shares); the access check below decides.
            say(f"Eigentümer nicht änderbar: {path}: {exc.strerror}")
        return owner.changed
    finally:
        os.close(folder)


def keep_account(uid: int, gid: int, mark: str = ACCOUNT_MARK) -> None:
    """Before anything is handed over: make sure that a rollback keeps the account.

    The updater (Alpha 91 as well) removes accounts that the failed update has created, except those that own
    a directory with content directly below /var/lib. Otherwise the files would belong to a free number."""
    try:
        os.mkdir(mark, 0o700)
    except FileExistsError:
        pass
    folder = os.open(mark, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        # Content first: with an empty directory the account would be removed.
        descriptor = os.open("LIESMICH", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
        try:
            if os.fstat(descriptor).st_size == 0:
                os.write(descriptor, MARK_TEXT.encode())
                os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.fchown(folder, uid, gid)
        os.fchmod(folder, 0o700)
        os.fsync(folder)
    finally:
        os.close(folder)
    parent = os.open(os.path.dirname(mark), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def rolling_back(release: str, journal: str = JOURNAL) -> bool:
    """The updater replaces *release* by the previous one; ownership must stay as it restores it.

    The previous release itself is started while the journal still exists, so it is not concerned."""
    import json

    try:
        with open(journal, encoding="utf-8") as stream:
            record = json.load(stream)
        if not str(record.get("state", "")).startswith("roll"):
            return False
        restored = record["entries"][record["paths"]["runtime_link"]]["target"]
        return os.path.realpath(restored) != os.path.realpath(release)
    except FileNotFoundError:
        return False
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return True


def allow_verifier(path: str, gid: int) -> None:
    """The service reads the passphrase verifier. Its directory belongs to root and stays closed for others."""
    folder, trusted = safe_paths.open_directory(os.path.dirname(path))
    try:
        info = os.fstat(folder)
        if not trusted or info.st_uid != 0:
            raise PrepareError(f"Verzeichnis der Zugangsdatei gehört nicht root: {os.path.dirname(path)[:120]}")
        if not info.st_mode & 0o001 and (info.st_gid != gid or not info.st_mode & 0o010):
            os.fchown(folder, 0, gid)
            os.fchmod(folder, stat.S_IMODE(info.st_mode) & ~0o020 | 0o010)
        try:
            descriptor = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                 dir_fd=folder)
        except FileNotFoundError:
            return  # not set up yet; the dashboard stays locked
        try:
            entry = os.fstat(descriptor)
            if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1:
                raise PrepareError("Zugangsdatei ist keine gewöhnliche Datei")
            os.fchown(descriptor, 0, gid)
            os.fchmod(descriptor, 0o640)
        finally:
            os.close(descriptor)
    finally:
        os.close(folder)


def prepare_lock(directory: str, gid: int) -> None:
    """The service may open the activity lock (that is enough for flock), but not create or replace files."""
    os.makedirs(directory, mode=0o711, exist_ok=True)
    folder = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if os.fstat(folder).st_uid != os.geteuid():
            raise PrepareError("Sperrverzeichnis gehört nicht root")
        os.fchmod(folder, 0o711)
        descriptor = os.open(ACTIVITY_LOCK, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
        try:
            os.fchown(descriptor, -1, gid)
            os.fchmod(descriptor, 0o640)
        finally:
            os.close(descriptor)
    finally:
        os.close(folder)


def keep_automounters_away(rule: str = UDEV_RULE, run: Callable[..., object] = subprocess.run) -> None:
    """Best effort: the scan itself refuses a mounted medium in any case."""
    try:
        os.makedirs(os.path.dirname(rule), mode=0o755, exist_ok=True)
        with open(f"{rule}.new", "w", encoding="utf-8") as stream:
            stream.write(UDEV_TEXT)
        os.chmod(f"{rule}.new", 0o644)
        os.replace(f"{rule}.new", rule)
        for command in (["udevadm", "control", "--reload"],
                        ["udevadm", "trigger", "--action=change", "--subsystem-match=block",
                         "--property-match=ID_BUS=usb"]):
            run(command, capture_output=True, timeout=10, check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        say(f"Automount-Regel nicht gesetzt: {exc}")


def blocked_part(path: str) -> str:
    """First part of the path that the calling user cannot pass."""
    current = ""
    for part in os.path.realpath(path).split("/")[1:]:
        current += f"/{part}"
        if not os.access(current, os.X_OK if os.path.isdir(current) else os.R_OK, effective_ids=True):
            return current
    return path


def access_problem(writable: list[str], readable: list[str]) -> str:
    """Runs with the rights of the service."""
    for path in writable:
        probe = f"{path}/.triagebox-start-{os.getpid()}"
        try:
            os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
            os.unlink(probe)
        except FileExistsError:
            pass
        except OSError as exc:
            return f"Der Webdienst kann nicht in {path} schreiben ({exc.strerror}, Stelle: {blocked_part(path)})"
    for path in readable:
        try:
            with open(path, "rb") as stream:
                stream.read(1)
        except OSError as exc:
            return f"Der Webdienst kann {path} nicht lesen ({exc.strerror}, Stelle: {blocked_part(path)})"
    return ""


def check_as(uid: int, gid: int, groups: list[int], writable: list[str], readable: list[str]) -> str:
    """Try the access in a child process that gives up all rights for good."""
    receive, send = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            os.close(receive)
            os.setgroups(groups)
            os.setgid(gid)
            os.setuid(uid)
            problem = "Rechteabgabe fehlgeschlagen" if os.getuid() != uid or os.geteuid() != uid else \
                access_problem(writable, readable)
            os.write(send, problem.encode()[:4000])
            os._exit(0)
        except BaseException as exc:  # noqa: BLE001 - never continue the parent's work in the child
            os.write(send, f"Zugriffsprüfung fehlgeschlagen: {type(exc).__name__}: {exc}".encode()[:4000])
            os._exit(1)
    os.close(send)
    with os.fdopen(receive, "rb") as stream:
        problem = stream.read().decode("utf-8", "replace")
    _pid, status = os.waitpid(child, 0)
    return problem or ("" if status == 0 else "Zugriffsprüfung wurde abgebrochen")


def prepare(environment: Mapping[str, str], release: str) -> None:
    try:
        account = pwd.getpwnam(USER)
    except KeyError:
        raise PrepareError(f"Benutzer {USER} fehlt (Systemmigration 0002-mobile-service)") from None
    if account.pw_uid == 0 or account.pw_gid == 0:
        raise PrepareError(f"Benutzer {USER} hat root-Rechte")

    def going_back() -> bool:
        return rolling_back(release)

    if going_back():
        raise PrepareError("Ein Update wird gerade zurückgenommen")
    directories = data_directories(environment, release)
    for path in directories:
        refuse_system_path(path, release)
    keep_account(account.pw_uid, account.pw_gid)
    for path in directories:
        make_missing(path)
        open_way(path, account.pw_gid)
        changed = hand_over(path, account.pw_uid, account.pw_gid, going_back)
        if changed:
            say(f"{path}: {changed} Objekte dem Webdienst übergeben")
    auth = environment.get("FORENSIC_TRIAGE_WEB_AUTH_FILE", "").strip() or DEFAULT_AUTH
    allow_verifier(auth, account.pw_gid)
    guard = environment.get("FORENSIC_TRIAGE_UPDATE_GUARD_FILE", "").strip() or DEFAULT_GUARD
    prepare_lock(environment.get("FORENSIC_TRIAGE_LOCK_DIR", "").strip() or
                 os.path.join(os.path.dirname(guard), "forensic-triage-locks"), account.pw_gid)
    keep_automounters_away()
    readable = [os.path.join(release, "web/index.html"), os.path.join(release, "src/forensic_triage/web.py"),
                os.path.join(release, ".venv/bin/forensic-triage-web")]
    if os.path.lexists(auth):
        readable.append(auth)
    problem = check_as(account.pw_uid, account.pw_gid, [account.pw_gid], directories, readable)
    if problem:
        raise PrepareError(problem)


def main() -> int:
    if os.geteuid() != 0:
        say("nur als root (ExecStartPre des Webdienstes)")
        return 2
    try:
        prepare(os.environ, os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__)))))
    except (PrepareError, OSError) as exc:
        say(f"TRIAGE//BOX startet nicht: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

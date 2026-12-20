"""AP0 probe S6 (root, DEV VM, synthetic tree only): ownership handover that can be resumed and reverted.

NOT product code and never run against real data."""
import hashlib, json, os, pwd, shutil, signal, stat, subprocess, sys, time
from pathlib import Path

BASE = Path("/var/lib/triagebox-work/ap0-s6"); DATA = BASE / "data"; JOURNAL = BASE / "journal.json"

class Refused(Exception):
    pass

def mount_id(fd):
    return next(int(l.split()[1]) for l in open(f"/proc/self/fdinfo/{fd}") if l.startswith("mnt_id:"))

def walk(root):
    """Yield (parent_fd, name, relative, stat, mount_id_of_directory_or_None); never follows a symlink."""
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    wanted = mount_id(root_fd)
    def visit(fd, prefix):
        for name in sorted(os.listdir(fd)):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            relative = prefix + name
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    if mount_id(child) != wanted:   # st_dev alone misses a bind mount of the same filesystem
                        raise Refused(f"mount point inside data tree: {relative}")
                    yield fd, name, relative, info
                    yield from visit(child, relative + "/")
                finally:
                    os.close(child)
            else:
                yield fd, name, relative, info
    yield None, ".", ".", os.fstat(root_fd)
    yield from visit(root_fd, "")
    os.close(root_fd)

def digest(fd, name):
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def snapshot(root):
    """Preflight: complete inventory before anything changes. Refuses what cannot be handled safely."""
    rows = {}
    for fd, name, relative, info in walk(root):
        kind = "dir" if stat.S_ISDIR(info.st_mode) else "file" if stat.S_ISREG(info.st_mode) else "link" if stat.S_ISLNK(info.st_mode) else "special"
        if kind == "special":
            raise Refused(f"special object: {relative}")
        if kind == "file" and info.st_nlink != 1:
            raise Refused(f"hard link (would change ownership outside the tree): {relative}")
        row = {"kind": kind, "uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode), "mtime_ns": info.st_mtime_ns}
        if kind == "file":
            row.update(size=info.st_size, sha256=digest(fd, name))
        if kind == "link":
            row["target"] = os.readlink(name, dir_fd=fd)
        rows[relative] = row
    return rows

def write_durable(path, data):
    tmp = path.with_suffix(".new")
    with open(tmp, "w") as stream:
        json.dump(data, stream); stream.flush(); os.fsync(stream.fileno())
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_RDONLY); os.fsync(fd); os.close(fd)

def apply(root, journal, restore=False, stop_after=None):
    changed = 0
    for fd, name, relative, info in walk(root):
        if relative not in journal:
            raise Refused(f"object appeared after preflight: {relative}")
        row = journal[relative]
        uid, gid = (row["uid"], row["gid"]) if restore else TARGET
        if (info.st_uid, info.st_gid) != (uid, gid):
            os.chown(name if fd is not None else root, uid, gid, dir_fd=fd, follow_symlinks=False)
            changed += 1
            if stop_after and changed >= stop_after:
                os.kill(os.getpid(), signal.SIGKILL)
    return changed

def differences(before, after, ownership=True):
    keys = [k for k in ("kind", "mode", "mtime_ns", "size", "sha256", "target", "uid", "gid") if ownership or k not in ("uid", "gid")]
    return [p for p in sorted(set(before) | set(after)) if p not in before or p not in after or any(before[p].get(k) != after[p].get(k) for k in keys)]

def build(files):
    shutil.rmtree(BASE, ignore_errors=True)
    (DATA / "casefiles/F-1/scans").mkdir(parents=True); (DATA / "results").mkdir()
    for i in range(files):
        (DATA / f"casefiles/F-1/scans/r{i:05d}.json").write_text(f"synthetisch {i}")
    (DATA / "results/private.txt").write_text("x"); os.chmod(DATA / "results/private.txt", 0o600)
    (BASE / "outside-secret").write_text("nicht anfassen"); os.chmod(BASE / "outside-secret", 0o600)
    os.symlink("/etc/shadow", DATA / "results/link-file")
    os.symlink(BASE, DATA / "results/link-dir")

def refused(label):
    try:
        snapshot(DATA)
        print(f"{label:44s} NOT REFUSED")
    except Refused as exc:
        print(f"{label:44s} refused: {exc}")

assert os.geteuid() == 0
subprocess.run("id tbx-web >/dev/null 2>&1 || useradd --system --no-create-home tbx-web", shell=True, check=True)
account = pwd.getpwnam("tbx-web"); TARGET = (account.pw_uid, account.pw_gid)

if sys.argv[1:2] == ["child"]:
    apply(DATA, json.loads(JOURNAL.read_text()), stop_after=int(sys.argv[2]))
    sys.exit(0)

print("== preflight refusals (nothing is changed)")
build(10); os.link(BASE / "outside-secret", DATA / "results/hard"); refused("hard link to a file outside the tree")
build(10); os.mkfifo(DATA / "results/pipe"); refused("FIFO in data tree")
build(10); (DATA / "results/m").mkdir(); subprocess.run(["mount", "-t", "tmpfs", "t", str(DATA / "results/m")], check=True); refused("foreign filesystem mounted inside"); subprocess.run(["umount", str(DATA / "results/m")])
build(10); (DATA / "results/b").mkdir(); subprocess.run(["mount", "--bind", str(BASE), str(DATA / "results/b")], check=True); refused("bind mount of the same filesystem inside"); subprocess.run(["umount", str(DATA / "results/b")])

print("== handover with 20000 files, killed midway, resumed, then reverted")
build(20000)
outside = (os.stat(BASE / "outside-secret").st_uid, os.stat("/etc/shadow").st_uid, os.stat("/etc/shadow").st_gid)
t = time.perf_counter(); journal = snapshot(DATA); write_durable(JOURNAL, journal)
print(f"preflight with SHA-256: {len(journal)} objects in {time.perf_counter()-t:.2f} s, journal {JOURNAL.stat().st_size/1e6:.1f} MB")
child = subprocess.run([sys.executable, __file__, "child", "7000"])
owned = sum(os.lstat(DATA / p if p != "." else DATA).st_uid == TARGET[0] for p in journal)
print(f"killed: returncode {child.returncode}, {owned}/{len(journal)} already handed over")
t = time.perf_counter(); n = apply(DATA, journal); print(f"resume changed {n} objects in {time.perf_counter()-t:.2f} s")
print("second run changes:", apply(DATA, journal))
after = snapshot(DATA)
print("content/mode/mtime differences:", differences(journal, after, ownership=False)[:3])
print("objects not owned by target:", sum((r["uid"], r["gid"]) != TARGET for r in after.values()))
print("outside files untouched:", outside == (os.stat(BASE / "outside-secret").st_uid, os.stat("/etc/shadow").st_uid, os.stat("/etc/shadow").st_gid))
print("symlinks themselves handed over, targets not:", after["results/link-file"]["uid"] == TARGET[0], os.stat("/etc/shadow").st_uid == 0)
apply(DATA, journal, restore=True)
print("after restore, differences to preflight (incl. owner):", differences(journal, snapshot(DATA))[:3])
(DATA / "results/new-after-preflight").write_text("y")
try:
    apply(DATA, journal)
except Refused as exc:
    print("late arrival:", exc)
shutil.rmtree(BASE); subprocess.run(["userdel", "tbx-web"])

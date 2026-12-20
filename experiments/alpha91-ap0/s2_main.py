"""Probe S2 (root, DEV VM, synthetic media): helper mounts, unprivileged scan process inventories via a dirfd."""
import array, ctypes, hashlib, json, os, signal, socket, stat, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, "/opt/tbx-harness/lib")
sys.path.insert(0, "/var/tmp/ap0/code")
import usbdisk

W = Path("/var/lib/triagebox-work/ap0-s2"); OUT = Path("/var/tmp/ap0/s2"); CODE = Path("/var/tmp/ap0/code")

def sh(*a, **k):
    return subprocess.run(a, check=k.pop("check", True), capture_output=True, text=True, **k).stdout

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def populate(root: Path, posix: bool):
    (root / "Dokumente").mkdir(); (root / "Dokumente/a.txt").write_text("synthetisch")
    (root / "private").mkdir(); (root / "private/inner.txt").write_text("inner-evidence")
    (root / "secret0600.txt").write_text("foreign-owned-evidence")
    subprocess.run(["zip", "-q", str(root / "Dokumente/gut.zip"), "a.txt"], cwd=root / "Dokumente", check=True)
    if posix:
        for p in (root / "secret0600.txt", root / "private", root / "private/inner.txt"):
            os.chown(p, 4321, 4321)
        os.chmod(root / "secret0600.txt", 0o600); os.chmod(root / "private", 0o700); os.chmod(root / "private/inner.txt", 0o600)
        os.symlink("/etc/shadow", root / "link_abs_shadow"); os.symlink("../../../../etc/shadow", root / "link_rel_escape")
        os.mkfifo(root / "fifo"); os.mknod(root / "blockdev_node", stat.S_IFBLK | 0o666, os.makedev(8, 0))

def build(name, fs):
    img = W / f"{name}.img"
    sh("truncate", "-s", "64M", str(img))
    sh(*{"ext4": ["mkfs.ext4", "-q", "-F"], "ntfs": ["mkntfs", "-Q", "-F"], "fat32": ["mkfs.vfat", "-F", "32"],
         "exfat": ["mkfs.exfat"]}[fs], str(img))
    mnt = W / "build"; mnt.mkdir(exist_ok=True)
    sh("mount", "-o", "loop", str(img), str(mnt))
    try:
        populate(mnt, fs == "ext4")
    finally:
        sh("umount", str(mnt))
    return img

class Scan:
    def __init__(self, caps="CAP_DAC_READ_SEARCH"):
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock = parent
        self.unit = f"ap0-scan-{os.getpid()}-{time.monotonic_ns()}"
        root = Path("/run/ap0-root"); root.mkdir(exist_ok=True); root.chmod(0o755)
        OUT.mkdir(parents=True, exist_ok=True); (OUT / "w").mkdir(exist_ok=True); (OUT / "w").chmod(0o777)
        props = ["DynamicUser=yes", "NoNewPrivileges=yes", "PrivateNetwork=yes", "PrivateDevices=yes",
                 f"RootDirectory={root}", "BindReadOnlyPaths=/usr", "BindReadOnlyPaths=/usr/bin:/bin",
                 "BindReadOnlyPaths=/usr/lib:/lib", "BindReadOnlyPaths=-/usr/lib64:/lib64", "MountAPIVFS=yes",
                 f"BindReadOnlyPaths={CODE}:/code", f"BindPaths={OUT/'w'}:/out", "ProtectProc=invisible",
                 "ProcSubset=pid", "RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes",
                 "SystemCallFilter=@system-service",
                 "SystemCallFilter=~open_by_handle_at name_to_handle_at @mount @privileged",
                 "SystemCallErrorNumber=EPERM", f"CapabilityBoundingSet={caps}", f"AmbientCapabilities={caps}",
                 "MemoryMax=300M", "TasksMax=16"]
        cmd = ["systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--service-type=exec", f"--unit={self.unit}"]
        for p in props:
            cmd += ["-p", p]
        self.proc = subprocess.Popen([*cmd, "--", "/usr/bin/python3", "-I", "-c",
                                      "exec(open('/code/s2_side.py').read())"], stdin=child, stderr=subprocess.PIPE)
        child.close()

    def call(self, op, fds=(), **kw):
        anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
        self.sock.sendmsg([json.dumps({"op": op, **kw}).encode()], anc)
        got = array.array("i")
        data, ancillary, _f, _a = self.sock.recvmsg(65536, socket.CMSG_SPACE(16))
        for level, kind, payload in ancillary:
            got.frombytes(payload[: len(payload) - len(payload) % got.itemsize])
        if not data:
            raise RuntimeError("scan process gone: " + self.proc.stderr.read().decode()[-600:])
        reply = json.loads(data)
        if got:
            reply["fds"] = list(got)
        return reply

    def close(self):
        try:
            self.call("exit")
        except (OSError, RuntimeError):
            pass
        self.sock.close(); self.proc.wait(timeout=20)

def device_busy(dev):
    """O_EXCL on a block device fails with EBUSY while any filesystem instance still holds it."""
    try:
        os.close(os.open(dev, os.O_RDONLY | os.O_EXCL))
        return False
    except OSError as exc:
        return exc.errno == 16

def mounts_of(dev):
    return [l.split()[1] for l in open("/proc/self/mounts") if l.startswith(dev)]

def partition(dev):
    return dev  # synthetic images here are partitionless

def helper_mount(dev, fs, detach=True, extra=""):
    sh("blockdev", "--setro", dev)
    mnt = Path(f"/run/ap0-mnt/{time.monotonic_ns()}"); mnt.mkdir(parents=True)
    options = "ro,nosuid,nodev,noexec" + (",noload" if fs == "ext4" else "") + extra
    sh("mount", "-o", options, dev, str(mnt))
    fd = os.open(mnt, os.O_RDONLY | os.O_DIRECTORY)
    if detach:
        sh("umount", "-l", str(mnt)); mnt.rmdir()
    return fd, mnt

def show(label, value):
    print(f"{label:34s} {json.dumps(value, ensure_ascii=False)}", flush=True)

def main():
    subprocess.run(["rm", "-rf", str(OUT)], check=True)
    assert os.geteuid() == 0 and socket.gethostname() == "triagebox-dev"
    W.mkdir(parents=True, exist_ok=True)
    (Path("/run/ap0-mnt")).mkdir(exist_ok=True); (Path("/run/ap0-mnt") / "host-secret.txt").write_text("HOST-SECRET")
    images = {fs: build(f"s2-{fs}", fs) for fs in ("ext4", "ntfs", "fat32", "exfat")}
    print("propagation of this (helper) namespace:", sh("findmnt", "-no", "PROPAGATION", "/").strip())

    for fs, img in images.items():
        print(f"===== {fs}")
        before = sha(img)
        dev = usbdisk.attach(str(img))
        # reference: the Alpha 90 way, root walks the mounted path
        fd, _ = helper_mount(dev, fs, detach=False)
        mnt = Path(os.readlink(f"/proc/self/fd/{fd}"))
        show("fstype/options", sh("findmnt", "-no", "FSTYPE,OPTIONS", "--target", str(mnt)).strip())
        from forensic_triage.fast_inventory import inventory_tree
        errors, special = [], []
        files, dirs = inventory_tree(mnt, "p1", None, errors, special_entries=special)
        ref = []
        for row in sorted(files + special, key=lambda r: r["path"]):
            row.pop("atime", None); ref.append(json.dumps(row, sort_keys=True))
        os.close(fd); sh("umount", str(mnt)); mnt.rmdir()

        scan = Scan()
        fd, mnt = helper_mount(dev, fs)
        scan.call("mount", [fd]); os.close(fd)
        show("identity", scan.call("identity"))
        walk = scan.call("walk", name=f"{fs}.jsonl"); show("walk", walk)
        got = (OUT / "w" / f"{fs}.jsonl").read_text().splitlines()
        show("identical to root walk", got == ref)
        if got != ref:
            print("\n".join(list(set(got) ^ set(ref))[:6]))
        show("hostile (detached mount)", scan.call("hostile"))
        # parser broker: descriptor goes back to the helper, which starts the unchanged Alpha 90 sandbox
        reply = scan.call("open_archive", path="Dokumente/gut.zip")
        handle = reply["fds"][0]
        info, root = os.fstat(handle), None
        from forensic_triage import parser_sandbox
        flags = __import__("fcntl").fcntl(handle, __import__("fcntl").F_GETFL)
        show("fd checks regular/O_PATH/access", [stat.S_ISREG(info.st_mode), bool(flags & os.O_PATH), flags & os.O_ACCMODE])
        for kind in ("7zip", "python"):
            request = {"kind": kind, "items": [{"fd_index": 0, "path": "Dokumente/gut.zip", "extension": "zip"}], "seconds": 5, "limits": {}}
            msgs, timed_out, error = parser_sandbox.run(kind, request, [handle], 5, 128,
                command=["/usr/bin/python3", "-I", "-c",
                         "import sys,json,socket,array,os,subprocess; s=socket.socket(fileno=0); d,a,_,_=s.recvmsg(65536,socket.CMSG_SPACE(64)); f=array.array('i'); f.frombytes(a[0][2][:4]); "
                         "r=subprocess.run(['/usr/bin/7z','l','-slt','/proc/self/fd/%d'%f[0]],capture_output=True,pass_fds=(f[0],),text=True); "
                         "print(json.dumps({'rc':r.returncode,'uid':os.getuid(),'names':[l for l in r.stdout.splitlines() if l.startswith('Path = ')][1:]}))"])
            show(f"parser sandbox {kind}", msgs or error)
        os.close(handle)
        show("busy while scan holds fd", [device_busy(dev), mounts_of(dev)])
        scan.call("release"); scan.close()
        time.sleep(0.5)
        show("busy after release", [device_busy(dev), mounts_of(dev), sh("pgrep", "-af", "ntfs-3g|mount.ntfs|exfat", check=False).strip()])

        if fs in ("ext4", "ntfs"):
            scan = Scan(); fd, mnt = helper_mount(dev, fs, detach=False)
            scan.call("mount", [fd]); os.close(fd)
            show("hostile (ATTACHED mount)", scan.call("hostile"))
            scan.call("release"); scan.close(); sh("umount", str(mnt)); mnt.rmdir()
            scan = Scan(caps=""); fd, mnt = helper_mount(dev, fs)
            scan.call("mount", [fd]); os.close(fd)
            walk = scan.call("walk", name=f"{fs}-nocap.jsonl")
            show("NO capability: walk", {k: walk[k] for k in ("files", "errors")})
            show("NO capability: 0600 file", scan.call("read", path="secret0600.txt"))
            scan.call("release"); scan.close()
        usbdisk.detach()
        show("image unchanged", before == sha(img))

    print("===== fault cases (ext4)")
    img = images["ext4"]; before = sha(img)
    dev = usbdisk.attach(str(img))
    # 1) scan process killed
    scan = Scan(); fd, _ = helper_mount(dev, "ext4"); scan.call("mount", [fd]); os.close(fd)
    scan.call("sleep"); show("kill: busy before", device_busy(dev))
    sh("systemctl", "kill", "--signal=SIGKILL", scan.unit); scan.proc.wait(timeout=20); scan.sock.close(); time.sleep(0.5)
    show("kill: busy after SIGKILL of scan", [device_busy(dev), mounts_of(dev)])
    # 2) helper crashes: helper is a separate process with its own mount namespace
    scan = Scan()
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    helper = subprocess.Popen(["unshare", "--mount", "--propagation", "private", "python3", "-c",
        "import os,socket,array,subprocess,time,sys; os.makedirs('/run/ap0-h',exist_ok=True); "
        f"subprocess.run(['mount','-o','ro,noload,nosuid,nodev,noexec','{dev}','/run/ap0-h'],check=True); "
        "fd=os.open('/run/ap0-h',os.O_RDONLY); s=socket.socket(fileno=0); s.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))]); time.sleep(600)"],
        stdin=b)
    b.close()
    got = array.array("i"); _d, anc, _f, _a = a.recvmsg(1, socket.CMSG_SPACE(4)); got.frombytes(anc[0][2][:4])
    scan.call("mount", [got[0]]); os.close(got[0])
    show("crash: visible in main namespace", mounts_of(dev))
    helper.kill(); helper.wait(); time.sleep(0.5)
    show("crash: scan still reads after helper died", scan.call("read", path="Dokumente/a.txt"))
    show("crash: busy while scan lives", [device_busy(dev), mounts_of(dev)])
    scan.call("release"); scan.close(); time.sleep(0.5)
    show("crash: busy after scan ends", device_busy(dev))
    # 3) medium removed and replaced during the job
    scan = Scan(); fd, _ = helper_mount(dev, "ext4"); scan.call("mount", [fd]); os.close(fd)
    name = os.path.basename(dev); seq = Path(f"/sys/block/{name}/diskseq").read_text().strip()
    usbdisk.detach()
    show("swap: read after removal", scan.call("read", path="secret0600.txt"))
    show("swap: walk after removal", scan.call("walk", name="gone.jsonl"))
    dev2 = usbdisk.attach(str(images["fat32"]), "TBXSYN0009")
    seq2 = Path(f"/sys/block/{os.path.basename(dev2)}/diskseq").read_text().strip()
    show("swap: device name, diskseq", {"old": [dev, seq], "new": [dev2, seq2]})
    show("swap: old fd shows new medium?", scan.call("read", path="secret0600.txt"))
    scan.call("release"); scan.close(); usbdisk.detach()
    show("image unchanged", before == sha(img))

def extra():
    W.mkdir(parents=True, exist_ok=True)
    from forensic_triage.fast_inventory import inventory_tree
    print("===== helper as systemd service (PrivateMounts) dies, ntfs-3g and ext4")
    for fs in ("ntfs", "ext4"):
        dev = usbdisk.attach(str(build(f"s2x-{fs}", fs)))
        sh("blockdev", "--setro", dev)
        scan = Scan()
        path = "/run/ap0-helper.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        Path(path).unlink(missing_ok=True); server.bind(path); server.listen(1)
        sh("systemd-run", "--quiet", "--collect", "--unit=ap0-helper", "-p", "PrivateMounts=yes", "python3", "-c",
           "import os,socket,array,subprocess,time; os.makedirs('/run/ap0-h2',exist_ok=True); "
           f"subprocess.run(['mount','-o','ro,nosuid,nodev,noexec','{dev}','/run/ap0-h2'],check=True); "
           "fd=os.open('/run/ap0-h2',os.O_RDONLY); subprocess.run(['umount','-l','/run/ap0-h2'],check=True); "
           f"s=socket.socket(socket.AF_UNIX); s.connect('{path}'); s.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))]); time.sleep(600)")
        conn, _ = server.accept()
        got = array.array("i"); _d, anc, _f, _a = conn.recvmsg(1, socket.CMSG_SPACE(4)); got.frombytes(anc[0][2][:4])
        scan.call("mount", [got[0]]); os.close(got[0]); conn.close(); server.close()
        show(f"{fs}: read with helper alive", scan.call("read", path="Dokumente/a.txt"))
        sh("systemctl", "kill", "--signal=SIGKILL", "ap0-helper"); time.sleep(1)
        show(f"{fs}: read after helper unit killed", scan.call("read", path="Dokumente/a.txt"))
        scan.call("release"); scan.close(); time.sleep(0.5)
        show(f"{fs}: device busy afterwards", device_busy(dev))
        usbdisk.detach()

    print("===== inventory cost, 100k files (ext4/bulk fixture)")
    dev = usbdisk.attach("/var/lib/triagebox-fixtures/bulk100k.img"); sh("blockdev", "--setro", dev)
    part = json.loads(sh("lsblk", "--json", "-o", "NAME,PATH,TYPE", dev))["blockdevices"][0]
    part = (part.get("children") or [{"path": dev}])[0]["path"]
    fs = sh("blkid", "-p", "-s", "TYPE", "-o", "value", part).strip()
    for round_ in (1, 2, 3):
        for label in ("root-path", "jail-dirfd"):
            fd, mnt = helper_mount(part, fs, detach=(label == "jail-dirfd"))
            sh("sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches")
            if label == "root-path":
                errors, special = [], []
                started = time.perf_counter()
                files, dirs = inventory_tree(mnt, "p1", None, errors, special_entries=special)
                result = {"files": len(files), "seconds": round(time.perf_counter() - started, 2)}
                rows = []
                for row in sorted(files + special, key=lambda r: r["path"]):
                    row.pop("atime", None); rows.append(json.dumps(row, sort_keys=True))
                ref = rows
                os.close(fd); sh("umount", str(mnt)); mnt.rmdir()
            else:
                scan = Scan(); scan.call("mount", [fd]); os.close(fd)
                walk = scan.call("walk", name="bulk.jsonl")
                result = {"files": walk["files"], "seconds": walk["seconds"],
                          "identical": (OUT / "w/bulk.jsonl").read_text().splitlines() == ref}
                scan.call("release"); scan.close()
            show(f"{fs} round {round_} {label}", result)
    import resource
    usbdisk.detach()

if sys.argv[1:] == ["extra"]:
    extra()
else:
    main()
    extra()

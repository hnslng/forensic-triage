"""Throwaway prototype of the root helper (AP0, NOT product code): socket activated, SO_PEERCRED, fixed schema."""
import array, json, os, pwd, re, socket, struct, subprocess, sys, tempfile, time
from pathlib import Path

MAX = 16 * 1024
ALLOWED_UID = pwd.getpwnam("tbx-web").pw_uid
SCHEMA = {"probe": set(), "prepare_medium": {"device", "diskseq", "size"}, "mount_readonly": {"device", "diskseq", "size", "partition"},
          "eject": {"device", "diskseq", "size"}}
NAME = re.compile(r"sd[a-z]{1,2}|sr[0-9]{1,2}")

class Refused(Exception):
    pass

def sys_text(name, leaf):
    return Path(f"/sys/class/block/{name}/{leaf}").read_text().strip()

def system_disks():
    """Whole disks that back any mounted filesystem or swap of the running system."""
    found = set()
    sources = [line.split()[2] for line in open("/proc/1/mountinfo")]
    sources += [f"{os.major(os.stat(l.split()[0]).st_rdev)}:{os.minor(os.stat(l.split()[0]).st_rdev)}" for l in open("/proc/swaps").read().splitlines()[1:] if l.startswith("/dev/")]
    for majmin in sources:
        link = Path("/sys/dev/block") / majmin
        if link.exists():
            node = link.resolve()
            found.add(node.parent.name if (node / "partition").exists() else node.name)
    return found

def verify(request):
    name = request["device"]
    if not isinstance(name, str) or not NAME.fullmatch(name) or not Path(f"/sys/block/{name}").exists():
        raise Refused("E_SCHEMA")
    if name in system_disks():
        raise Refused("E_SYSTEM_DISK")
    if "/usb" not in os.path.realpath(f"/sys/block/{name}") and not name.startswith("sr"):
        raise Refused("E_NOT_REMOVABLE")
    if sys_text(name, "diskseq") != str(request["diskseq"]) or int(sys_text(name, "size")) * 512 != request["size"]:
        raise Refused("E_IDENTITY_CHANGED")
    return f"/dev/{name}"

def handle(request):
    command = request["cmd"]
    if command == "probe":
        status = dict(l.split(":", 1) for l in open("/proc/self/status").read().splitlines())
        unit = subprocess.run(["systemd-run", "--quiet", "--pipe", "--wait", "--collect", "-p", "DynamicUser=yes", "id", "-u"], capture_output=True, text=True)
        return {"uid": os.getuid(), "CapEff": status["CapEff"].strip(), "transient_unit": unit.stdout.strip() or unit.stderr.strip()[-120:]}, []
    device = verify(request)
    subprocess.run(["blockdev", "--setro", device], check=True, capture_output=True)
    ro = subprocess.run(["blockdev", "--getro", device], check=True, capture_output=True, text=True).stdout.strip()
    if ro != "1":
        raise Refused("E_INTERNAL")
    if command == "prepare_medium":
        kind = subprocess.run(["blkid", "-p", "-o", "value", "-s", "PTTYPE", device], capture_output=True, text=True).stdout.strip()
        return {"readonly": True, "pttype": kind}, []
    if command == "eject":
        done = subprocess.run(["eject", device], capture_output=True, text=True)
        return {"eject_rc": done.returncode, "stderr": done.stderr.strip()[-120:]}, []
    part = device + str(int(request["partition"])) if request["partition"] else device
    mountpoint = tempfile.mkdtemp(dir="/run/tbx-helper")
    done = subprocess.run(["mount", "-o", "ro,nosuid,nodev,noexec", part, mountpoint], capture_output=True, text=True)
    if done.returncode:
        subprocess.run(["umount", "-l", mountpoint], capture_output=True)  # ntfs-3g can leave a half mount
        os.rmdir(mountpoint)
        return {"mount_rc": done.returncode, "stderr": done.stderr.strip()[-160:]}, []
    fd = os.open(mountpoint, os.O_RDONLY | os.O_DIRECTORY)
    subprocess.run(["umount", "-l", mountpoint], check=True)
    for attempt in range(50):  # a FUSE (ntfs-3g) lazy unmount finishes asynchronously
        try:
            os.rmdir(mountpoint)
            break
        except OSError:
            if attempt == 49:
                raise
            time.sleep(0.02)
    return {"mounted": True, "fstype_fd": os.listdir(fd)[:4]}, [fd]

def serve(conn):
    pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    conn.settimeout(5)
    fds = []
    try:
        if uid != ALLOWED_UID:
            raise Refused("E_PEER")
        raw, anc, flags, _ = conn.recvmsg(MAX + 1, socket.CMSG_SPACE(64))
        if anc or len(raw) > MAX or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise Refused("E_SCHEMA")
        request = json.loads(raw)
        if not isinstance(request, dict) or request.get("cmd") not in SCHEMA or set(request) != {"cmd", *SCHEMA[request["cmd"]]} \
           or any(type(request.get(k, 0)) is not int for k in ("diskseq", "size", "partition") if k in request) or not 0 <= request.get("partition", 0) <= 128:
            raise Refused("E_SCHEMA")
        reply, fds = handle(request)
    except Refused as exc:
        reply = {"error": str(exc)}
    except (ValueError, UnicodeError):
        reply = {"error": "E_SCHEMA"}
    except Exception as exc:
        reply = {"error": "E_INTERNAL", "detail": f"{type(exc).__name__}: {exc}"[:160]}
    print(f"audit peer_uid={uid} reply={reply.get('error', 'ok')}", flush=True)
    anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
    try:
        conn.sendmsg([json.dumps(reply).encode()], anc)
    except OSError:
        pass
    for fd in fds:
        os.close(fd)

server = socket.socket(fileno=3)
while True:
    conn, _ = server.accept()
    with conn:
        serve(conn)

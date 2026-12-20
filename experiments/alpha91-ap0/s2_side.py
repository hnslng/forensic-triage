"""Runs as the unprivileged scan user inside the jail. Gets directory descriptors over stdin (a Unix socket)."""
import array, json, os, socket, sys, time
sys.path.insert(0, "/code")

sock = socket.socket(fileno=0)

def recv():
    fds = array.array("i")
    data, anc, _f, _a = sock.recvmsg(65536, socket.CMSG_SPACE(4 * fds.itemsize))
    for level, kind, payload in anc:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds.frombytes(payload[: len(payload) - len(payload) % fds.itemsize])
    return data.decode(), list(fds)

def send(obj, fds=()):
    anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else []
    sock.sendmsg([json.dumps(obj).encode()], anc)

def attempt(label, fn):
    try:
        return {label: fn()}
    except OSError as exc:
        return {label: f"DENIED {type(exc).__name__} errno={exc.errno}"}

def read(path, dirfd=None, n=64):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK, dir_fd=dirfd)
    try:
        return os.read(fd, n).decode(errors="replace").strip()[:40]
    finally:
        os.close(fd)

fd = None
while True:
    text, fds = recv()
    if not text:
        break
    cmd = json.loads(text)
    op = cmd["op"]
    if op == "mount":
        fd = fds[0]
        send({"ok": True})
    elif op == "identity":
        status = dict(l.split(":", 1) for l in open("/proc/self/status").read().splitlines())
        send({"uid": os.getuid(), "CapEff": status["CapEff"].strip(), "NoNewPrivs": status["NoNewPrivs"].strip(),
              "root": sorted(os.listdir("/")), "dev": sorted(os.listdir("/dev"))})
    elif op == "walk":
        from pathlib import Path
        from forensic_triage.fast_inventory import inventory_tree
        try:
            os.fchdir(fd)
        except OSError as exc:
            send({"fchdir": f"DENIED errno={exc.errno}"})
            continue
        errors, special = [], []
        started = time.perf_counter()
        files, dirs = inventory_tree(Path("."), "p1", None, errors, special_entries=special)
        seconds = time.perf_counter() - started
        os.chdir("/")
        if os.path.exists("/out/" + cmd["name"]):
            os.unlink("/out/" + cmd["name"])  # previous run used another dynamic UID
        with open("/out/" + cmd["name"], "w") as out:
            for row in sorted(files + special, key=lambda r: r["path"]):
                row.pop("atime", None)
                out.write(json.dumps(row, sort_keys=True) + "\n")
        send({"files": len(files), "dirs": len(dirs), "special": [(r["path"], r["object_type"]) for r in special][:8],
              "errors": errors[:4], "seconds": round(seconds, 3)})
    elif op == "hostile":
        result = {}
        for label, fn in (
            ("read_foreign_0600", lambda: read("secret0600.txt", fd)),
            ("read_in_0700_dir", lambda: read("private/inner.txt", fd)),
            ("create_file", lambda: os.close(os.open("new.txt", os.O_WRONLY | os.O_CREAT, dir_fd=fd)) or "CREATED"),
            ("open_device_node", lambda: read("blockdev_node", fd)),
            ("follow_abs_symlink", lambda: read("link_abs_shadow", fd)),
            ("follow_rel_symlink", lambda: read("link_rel_escape", fd)),
            ("dotdot_stat", lambda: "SAME_AS_ROOT" if os.stat("..", dir_fd=fd).st_ino == os.fstat(fd).st_ino and os.stat("..", dir_fd=fd).st_dev == os.fstat(fd).st_dev else "PARENT VISIBLE"),
            ("dotdot_listing", lambda: sorted(os.listdir(os.open("..", os.O_RDONLY, dir_fd=fd)))[:12]),
            ("dotdot_shadow", lambda: read("../" * 8 + "etc/shadow", fd, 5)),
            ("dotdot_hostsecret", lambda: read("../host-secret.txt", fd)),
        ):
            result.update(attempt(label, fn))
        send(result)
    elif op == "read":
        send(attempt("read", lambda: read(cmd["path"], fd, 64)))
    elif op == "open_archive":
        handle = os.open(cmd["path"], os.O_RDONLY, dir_fd=fd)
        send({"ok": True}, [handle])
        os.close(handle)
    elif op == "release":
        os.close(fd)
        fd = None
        send({"ok": True})
    elif op == "sleep":
        send({"ok": True})
        time.sleep(600)
    elif op == "exit":
        send({"ok": True})
        break

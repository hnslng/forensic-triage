import array, json, socket, sys
from pathlib import Path
def ask(payload, fds=()):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        s.connect("/run/tbx-helper.sock")
    except OSError as exc:
        return f"connect refused errno={exc.errno}"
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    s.sendmsg([raw], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))] if fds else [])
    try:
        data, anc, _f, _a = s.recvmsg(65536, socket.CMSG_SPACE(16))
    except OSError as exc:
        return f"closed by helper errno={exc.errno}"
    return data.decode() + (" +fd" if anc else "")
for label, payload in json.loads(sys.argv[1]):
    if payload == "OVERSIZE":
        payload = b'{"cmd":"probe","x":"' + b"a" * 20000 + b'"}'
    print(f"  {label:34s} {ask(payload)}")

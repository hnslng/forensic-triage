#!/usr/bin/env bash
# AP0 probe S3 (root, DEV VM): what do adb / usbmuxd / ifuse need without root?
set -u
[[ $(hostname) == triagebox-dev ]] || exit 1
run() { echo "\$ $*"; "$@" 2>&1 | sed 's/^/  /'; }
node() { for d in /sys/bus/usb/devices/*; do [[ $(cat $d/serial 2>/dev/null) == TBXSYNPHONE1 ]] && printf '/dev/bus/usb/%03d/%03d' $(cat $d/busnum) $(cat $d/devnum); done; }
gadget() { python3 /var/tmp/ap0/code/s3_gadget.py $1 >/tmp/ap0-gadget.log 2>&1 & GP=$!; sleep 2; udevadm settle; }
ungadget() { kill $GP; wait $GP 2>/dev/null; sleep 1; }
echo "== stock configuration"
run systemctl cat usbmuxd.service
run grep -v '^#' /usr/lib/udev/rules.d/39-usbmuxd.rules
ls /usr/lib/udev/rules.d/ | grep -i -E "android|adb|fuse|libmtp" 
run ls -ld /var/lib/lockdown /usr/bin/fusermount3 /dev/fuse
id usbmux
id tbx-mobile 2>/dev/null || useradd --system --home-dir /var/lib/ap0-mobile --create-home --shell /usr/sbin/nologin tbx-mobile
asm() { systemd-run --quiet --pipe --wait --collect -p User=tbx-mobile -p NoNewPrivileges=yes -p ProtectSystem=strict -p ReadWritePaths=/var/lib/ap0-mobile -p PrivateTmp=yes -E HOME=/var/lib/ap0-mobile "$@"; }
pkill -x adb; true

echo "== Android: stock udev permissions"
gadget android; N=$(node); echo "node=$N $(stat -c '%a %U:%G' $N)"; udevadm info -q property $N | grep -E "ID_USB_INTERFACES|ID_VENDOR_ID|adb_user|TAGS"
run asm -- sh -c 'id; adb start-server >/dev/null 2>&1; sleep 3; adb devices -l; adb kill-server'
ungadget
echo "== Android: narrow udev rule (interface ff/42/01 -> group tbx-mobile 0660)"
cat > /run/udev/rules.d/70-ap0-adb.rules <<'R'
SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ENV{ID_USB_INTERFACES}=="*:ff4201:*", GROUP="tbx-mobile", MODE="0660"
R
udevadm control --reload; gadget android; N=$(node); echo "node=$N $(stat -c '%a %U:%G' $N)"
echo "other usb nodes: $(stat -c '%a %U:%G' /dev/bus/usb/*/001 | sort | uniq -c)"
run asm -- sh -c 'adb start-server >/dev/null 2>&1; sleep 4; adb devices -l; echo "tcp listener:"; ss -ltnp | grep 5037; ls -l ~/.android; adb kill-server'
echo "-- who can talk to a default TCP adb server? (nobody asks the running server)"
asm -- sh -c 'adb start-server >/dev/null 2>&1; sleep 8' & BG=$!; sleep 4
run setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp adb devices -l
wait $BG
echo "-- server on a unix socket in a private directory instead"
install -d -m 0750 -o tbx-mobile -g tbx-mobile /run/ap0-adb
run asm -p ReadWritePaths=/run/ap0-adb -p DevicePolicy=closed -p "DeviceAllow=char-usb_device rw" -p PrivateNetwork=yes -E ADB_SERVER_SOCKET=localfilesystem:/run/ap0-adb/sock -- sh -c 'adb start-server 2>&1 | tail -1; sleep 4; adb devices -l; ss -ltn | grep -c 5037; ls -l /run/ap0-adb; adb kill-server'
run asm -p ReadWritePaths=/run/ap0-adb -E ADB_SERVER_SOCKET=localfilesystem:/run/ap0-adb/sock -- sh -c 'adb start-server >/dev/null 2>&1; adb devices >/dev/null; setsid sleep 0'
asm -p ReadWritePaths=/run/ap0-adb -E ADB_SERVER_SOCKET=localfilesystem:/run/ap0-adb/sock -- sh -c 'adb start-server >/dev/null 2>&1; sleep 8' & BG=$!; sleep 4
run setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp ADB_SERVER_SOCKET=localfilesystem:/run/ap0-adb/sock adb devices -l
wait $BG
echo "adb processes left after the units ended: $(pgrep -xc adb)"
ungadget; rm /run/udev/rules.d/70-ap0-adb.rules; udevadm control --reload; rm -rf /run/ap0-adb

echo "== iPhone identity (05ac:12a8, interface ff/fe/02)"
systemctl stop usbmuxd 2>/dev/null
gadget iphone; sleep 4; N=$(node); echo "node=$N $(stat -c '%a %U:%G' $N)"
run systemctl is-active usbmuxd
P=$(pgrep -x usbmuxd | head -1); [[ -n $P ]] && { run ps -o user,group,pid,args -p $P; grep -E "CapEff|NoNewPrivs" /proc/$P/status; ls -l /proc/$P/fd | grep -E "bus/usb|socket" | head -3; }
run ls -l /run/usbmuxd
run journalctl -u usbmuxd --since -30s --no-pager -o cat
echo "-- access as nobody (not in any group)"
run setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp timeout 8 idevice_id -l
run setpriv --reuid=65534 --regid=65534 --clear-groups python3 -c 'import socket,struct,plistlib
s=socket.socket(socket.AF_UNIX); s.connect("/run/usbmuxd")
def ask(m):
    d=plistlib.dumps(dict(m,ProgName="ap0",ClientVersionString="ap0")); s.sendall(struct.pack("<IIII",16+len(d),1,8,1)+d)
    n=struct.unpack("<I",s.recv(4))[0]-4; b=b""
    while len(b)<n: b+=s.recv(n-len(b))
    return plistlib.loads(b[12:])
print("ReadBUID ->", "BUID" in ask({"MessageType":"ReadBUID"}))
print("ListDevices ->", len(ask({"MessageType":"ListDevices"}).get("DeviceList",[])))'
echo "-- same from a unit with InaccessiblePaths (candidate for the web service)"
run systemd-run --quiet --pipe --wait --collect -p DynamicUser=yes -p InaccessiblePaths=-/run/usbmuxd -- idevice_id -l
ungadget

echo "== FUSE as unprivileged user (needed by ifuse)"
cat > /tmp/ap0-fuse.py <<'P'
import os, socket, subprocess, array, sys, tempfile
a, b = socket.socketpair(); d = tempfile.mkdtemp()
r = subprocess.run(["/usr/bin/fusermount3", "-o", "ro", d], env={"_FUSE_COMMFD": str(b.fileno())}, pass_fds=(b.fileno(),), capture_output=True, text=True)
print("fusermount3 rc", r.returncode, r.stderr.strip()[:90])
if r.returncode == 0:
    subprocess.run(["/usr/bin/fusermount3", "-u", "-z", d])
P
cat > /tmp/ap0-userns.py <<'P'
import ctypes, os, tempfile
libc = ctypes.CDLL(None, use_errno=True); uid, gid = os.getuid(), os.getgid()
if libc.unshare(0x10000000 | 0x00020000):  # CLONE_NEWUSER | CLONE_NEWNS
    raise SystemExit(f"unshare errno {ctypes.get_errno()}")
open("/proc/self/setgroups", "w").write("deny"); open("/proc/self/uid_map", "w").write(f"0 {uid} 1"); open("/proc/self/gid_map", "w").write(f"0 {gid} 1")
d = tempfile.mkdtemp(); fd = os.open("/dev/fuse", os.O_RDWR)
rc = libc.mount(b"ap0", d.encode(), b"fuse", 1, f"fd={fd},rootmode=40000,user_id=0,group_id=0".encode())
print("fuse mount in private user+mount namespace rc", rc, "errno", ctypes.get_errno() if rc else 0)
P
chmod 644 /tmp/ap0-fuse.py /tmp/ap0-userns.py
for nnp in no yes; do echo "-- NoNewPrivileges=$nnp"; run systemd-run --quiet --pipe --wait --collect -p User=tbx-mobile -p NoNewPrivileges=$nnp -- python3 -c "$(cat /tmp/ap0-fuse.py)"; done
run systemd-run --quiet --pipe --wait --collect -p User=tbx-mobile -p NoNewPrivileges=yes -- python3 -c "$(cat /tmp/ap0-userns.py)"
run sh -c 'ifuse --version'
rm -rf /tmp/ap0-*; pkill -x adb; userdel -r tbx-mobile 2>/dev/null; true

#!/usr/bin/env python3
"""Guest replacement for the harness usbdisk.py: Debian 12 has no legacy g_mass_storage module,
so the same virtual USB stick (dummy_hcd) is built through configfs. Same command line."""
import json, os, socket, subprocess, sys, time
from pathlib import Path

G = Path("/sys/kernel/config/usb_gadget/tbxdisk")

def run(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True).stdout

def find(serial):
    data = json.loads(run("lsblk", "--json", "--bytes", "--output", "PATH,TYPE,TRAN,SERIAL,MODEL"))
    for node in data["blockdevices"]:
        if node.get("tran") == "usb" and node.get("type") == "disk" and str(node.get("serial") or "").startswith(serial):
            return node["path"]
    return None

def detach():
    if G.exists():
        try:
            (G / "UDC").write_text("\n")
        except OSError:
            pass
        link = G / "configs/c.1/mass_storage.0"
        if link.is_symlink():
            link.unlink()
        for p in (G / "configs/c.1/strings/0x409", G / "configs/c.1", G / "functions/mass_storage.0", G / "strings/0x409", G):
            if p.exists():
                p.rmdir()
    run("udevadm", "settle", check=False)
    for _ in range(300):
        if find("TBXSYN") is None:
            return
        time.sleep(0.1)
    raise SystemExit("virtual stick not removed")

def attach(image, serial="TBXSYN0001"):
    assert os.geteuid() == 0 and socket.gethostname() == "triagebox-dev"
    image = str(Path(image).resolve())
    assert image.startswith(("/var/lib/triagebox-fixtures/", "/var/lib/triagebox-work/"))
    detach()
    for module in ("dummy_hcd", "libcomposite"):
        run("modprobe", module)
    (G / "strings/0x409").mkdir(parents=True)
    (G / "idVendor").write_text("0x0525"); (G / "idProduct").write_text("0xa4a5")
    (G / "strings/0x409/serialnumber").write_text(serial)
    (G / "configs/c.1/strings/0x409").mkdir(parents=True)
    (G / "functions/mass_storage.0").mkdir()
    (G / "functions/mass_storage.0/lun.0/removable").write_text("1")
    (G / "functions/mass_storage.0/lun.0/file").write_text(image)
    os.symlink(G / "functions/mass_storage.0", G / "configs/c.1/mass_storage.0")
    (G / "UDC").write_text(os.listdir("/sys/class/udc")[0])
    for _ in range(600):
        path = find(serial)
        if path:
            run("udevadm", "settle")
            if int(run("blockdev", "--getsize64", path)) == Path(image).stat().st_size:
                return path
        time.sleep(0.1)
    raise SystemExit("virtual stick did not appear")

if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "attach":
        print(attach(sys.argv[2], *sys.argv[3:4]))
    elif sys.argv[1:] == ["detach"]:
        detach()
    else:
        print(find(sys.argv[2] if len(sys.argv) > 2 else "TBXSYN") or "")

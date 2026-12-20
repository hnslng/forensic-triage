"""Emulated phone USB interface (dummy_hcd + FunctionFS). Descriptors only, no phone protocol.
usage: s3_gadget.py android|iphone   -> stays bound until killed"""
import os, signal, struct, subprocess, sys, time
from pathlib import Path

KINDS = {"android": ("0x18d1", "0x4ee7", (0xFF, 0x42, 0x01)), "iphone": ("0x05ac", "0x12a8", (0xFF, 0xFE, 0x02))}
vid, pid, (cls, sub, proto) = KINDS[sys.argv[1]]
G = Path("/sys/kernel/config/usb_gadget/ap0"); MNT = Path("/dev/ap0-ffs")

def write(path, value):
    path.write_text(value)

def teardown(*_):
    try:
        write(G / "UDC", "\n")
    except OSError:
        pass
    for p in (G / "configs/c.1/ffs.ap0",):
        if p.is_symlink():
            p.unlink()
    subprocess.run(["umount", "-l", str(MNT)], check=False, capture_output=True)
    for p in (G / "configs/c.1/strings/0x409", G / "configs/c.1", G / "functions/ffs.ap0", G / "strings/0x409", G, MNT):
        if p.exists():
            p.rmdir()
    sys.exit(0)

subprocess.run(["modprobe", "-r", "g_mass_storage"], check=False)
for module in ("dummy_hcd", "libcomposite", "usb_f_fs"):
    subprocess.run(["modprobe", module], check=True)
G.mkdir()
write(G / "idVendor", vid); write(G / "idProduct", pid)
(G / "strings/0x409").mkdir()
write(G / "strings/0x409/serialnumber", "TBXSYNPHONE1"); write(G / "strings/0x409/manufacturer", "Synthetic"); write(G / "strings/0x409/product", "Gadget phone")
(G / "configs/c.1/strings/0x409").mkdir(parents=True)
(G / "functions/ffs.ap0").mkdir()
os.symlink(G / "functions/ffs.ap0", G / "configs/c.1/ffs.ap0")
MNT.mkdir()
subprocess.run(["mount", "-t", "functionfs", "ap0", str(MNT)], check=True)

def interface():
    return struct.pack("<BBBBBBBBB", 9, 4, 0, 0, 2, cls, sub, proto, 1)

def endpoint(address, size):
    return struct.pack("<BBBBHB", 7, 5, address, 2, size, 0)

body = b"".join([interface(), endpoint(0x81, 64), endpoint(0x01, 64), interface(), endpoint(0x81, 512), endpoint(0x01, 512)])
desc = struct.pack("<IIIII", 3, 20 + len(body), 3, 3, 3) + body
strings = struct.pack("<IIII", 2, 16 + 2 + 2, 1, 1) + struct.pack("<H", 0x409) + b"x\0"
ep0 = os.open(MNT / "ep0", os.O_RDWR)
os.write(ep0, desc); os.write(ep0, strings)
signal.signal(signal.SIGTERM, teardown)
write(G / "UDC", os.listdir("/sys/class/udc")[0])
print("bound", flush=True)
while True:
    time.sleep(1)

#!/usr/bin/env bash
# AP0 probe S1 (root, DEV VM only, synthetic media): TSK and blkid without UID 0.
set -u
H=/opt/tbx-harness/lib; OUT=/var/tmp/ap0/s1; rm -rf $OUT; mkdir -p $OUT; chmod 755 /var/tmp/ap0 $OUT
F=/var/lib/triagebox-fixtures
disk() { python3 $H/usbdisk.py attach "$F/$1"; }
# run as an unprivileged transient unit; $1=label, rest: extra -p properties until "--"
unit() { local props=(); while [[ $1 != -- ]]; do props+=(-p "$1"); shift; done; shift
  systemd-run --quiet --pipe --wait --collect -p DynamicUser=yes -p NoNewPrivileges=yes -p PrivateNetwork=yes "${props[@]}" -- "$@"; }
ROOTDIR=/run/ap0-root; install -d -m 0755 $ROOTDIR
JAIL=(RootDirectory=$ROOTDIR BindReadOnlyPaths=$(readlink -f /etc/localtime):/etc/localtime PrivateDevices=yes BindReadOnlyPaths=/usr BindReadOnlyPaths=/usr/bin:/bin BindReadOnlyPaths=/usr/lib:/lib BindReadOnlyPaths=-/usr/lib64:/lib64 MountAPIVFS=yes ProtectProc=invisible ProcSubset=pid CapabilityBoundingSet= RestrictAddressFamilies=AF_UNIX "SystemCallFilter=@system-service" "SystemCallFilter=~open_by_handle_at name_to_handle_at @mount @privileged" SystemCallErrorNumber=EPERM)

python3 $H/usbdisk.py detach
H0=$(sha256sum $F/fat32.img | cut -c1-64); DEV=$(disk fat32.img); blockdev --setro $DEV
OTHER=/dev/sda; echo "medium=$DEV other(system)=$OTHER node=$(stat -c '%a %U:%G' $DEV)"
PROBE='id; grep -E "CapEff|NoNewPrivs|Seccomp:" /proc/self/status; exec 2>&1; '
echo "== A: unprivileged, fd inherited by root shell, no caps"
systemd-run --quiet --pipe --wait --collect -p StandardInput=file:$DEV -p DynamicUser=yes -p NoNewPrivileges=yes bash -c "$PROBE mmls /proc/self/fd/0 | head -3; echo rc=\${PIPESTATUS[0]}; dd if=/proc/self/fd/0 bs=512 count=1 status=none | wc -c"
echo "== A2: setpriv nobody with inherited fd 3 (read via fd works, reopen?)"
setpriv --reuid=65534 --regid=65534 --clear-groups bash -c "python3 -c 'import os;print(\"direct read on fd:\",len(os.read(3,512)))'; mmls /proc/self/fd/3 2>&1 | head -2; mmls $DEV 2>&1 | head -2" 3<$DEV
echo "== B: jail + CAP_DAC_READ_SEARCH + DeviceAllow only the medium, node bound"
B=("${JAIL[@]}"); B[${#B[@]}]=CapabilityBoundingSet=CAP_DAC_READ_SEARCH
unit "${B[@]}" AmbientCapabilities=CAP_DAC_READ_SEARCH DevicePolicy=closed "DeviceAllow=$DEV r" BindReadOnlyPaths=$DEV -- bash -c "$PROBE mmls $DEV | tail -2; echo rc=\${PIPESTATUS[0]}"
echo "== C: jail, NO capability, group disk + DeviceAllow only the medium"
unit "${JAIL[@]}" SupplementaryGroups=disk DevicePolicy=closed "DeviceAllow=$DEV r" BindReadOnlyPaths=$DEV -- bash -c "$PROBE mmls $DEV | tail -2; echo rc=\${PIPESTATUS[0]}; echo -n 'write open: '; (: >>$DEV) && echo ALLOWED; echo -n 'read ro open ok: '; head -c 512 $DEV | wc -c"
echo "== C2: same unit tries the system disk even though it is bound into the jail"
unit "${JAIL[@]}" SupplementaryGroups=disk DevicePolicy=closed "DeviceAllow=$DEV r" BindReadOnlyPaths=$DEV BindReadOnlyPaths=$OTHER -- bash -c "exec 2>&1; echo -n 'system disk: '; head -c 512 $OTHER | wc -c; ls /dev; mknod /tmp/x b 8 0; true"
echo "== C3: group disk but no DeviceAllow"
unit "${JAIL[@]}" SupplementaryGroups=disk DevicePolicy=closed BindReadOnlyPaths=$DEV -- bash -c "exec 2>&1; mmls $DEV | head -2"
echo "== C4: blockdev --setrw from the unit"
unit "${JAIL[@]}" SupplementaryGroups=disk DevicePolicy=closed "DeviceAllow=$DEV r" BindReadOnlyPaths=$DEV -- bash -c "exec 2>&1; blockdev --setrw $DEV; echo rc=\$?"; echo "getro after: $(blockdev --getro $DEV)"
python3 $H/usbdisk.py detach
echo "fat32 unchanged: $([[ $H0 == $(sha256sum $F/fat32.img | cut -c1-64) ]] && echo yes || echo NO)"

echo "== C5: sg node, fd route, by-diskseq (PrivateDevices=yes, only the medium bound)"
DEV=$(disk fat32.img); blockdev --setro $DEV; SG=/dev/$(ls /sys/block/$(basename $DEV)/device/scsi_generic); SEQ=$(cat /sys/block/$(basename $DEV)/diskseq)
ls -l /dev/disk/by-diskseq/ | grep -c . ; ls -l /dev/disk/by-diskseq/$SEQ; echo "sg=$SG $(stat -c '%a %U:%G' $SG)"
unit "${JAIL[@]}" SupplementaryGroups=disk DevicePolicy=closed "DeviceAllow=$DEV r" BindReadOnlyPaths=$DEV BindReadOnlyPaths=$SG -- bash -c "exec 2>&1; ls /dev | tr '\n' ' '; echo; head -c1 $SG | wc -c"
unit "${JAIL[@]}" SupplementaryGroups=disk DevicePolicy=closed "DeviceAllow=$DEV r" BindReadOnlyPaths=$DEV StandardInput=file:$DEV -- bash -c "exec 2>&1; mmls /proc/self/fd/0 | tail -1"
echo "== C6: optical node (VM's own virtual DVD, permission test only, no case data)"
python3 $H/usbdisk.py detach
unit "${JAIL[@]}" SupplementaryGroups=cdrom DevicePolicy=closed "DeviceAllow=/dev/sr0 r" BindReadOnlyPaths=/dev/sr0 -- bash -c "exec 2>&1; fsstat /dev/sr0 | head -3"
unit "${JAIL[@]}" DevicePolicy=closed "DeviceAllow=/dev/sr0 r" BindReadOnlyPaths=/dev/sr0 -- bash -c "exec 2>&1; head -c 2048 /dev/sr0 | wc -c"
python3 $H/usbdisk.py detach

echo "== D: results identical to root for all fixtures (variant C)"
printf '%-22s %-6s %-6s %-6s %s\n' image mmls fsstat fls blkid
for img in fat32 exfat ntfs ext4 fat32-nopart exfat-nopart ntfs-nopart ext4-nopart ext4-dirty mbr-extended damaged-gpt damaged-mbr unknown-content blank; do
  s=$(sha256sum $F/$img.img | cut -c1-64); DEV=$(disk $img.img); blockdev --setro $DEV
  off=$(mmls $DEV 2>/dev/null | awk '$1 ~ /^[0-9]+:$/ && $2 ~ /^[0-9]+:/ {print $3+0; exit}')
  cat > $OUT/run.sh <<S
d=$DEV; o=\$1; a=(${off:+-o $off})
mmls \$d > \$o/mmls 2>&1; echo \$? >> \$o/mmls
fsstat "\${a[@]}" \$d > \$o/fsstat 2>&1; echo \$? >> \$o/fsstat
fls -r -p -u -m / "\${a[@]}" \$d > \$o/fls 2>&1; echo \$? >> \$o/fls
blkid -p -o export \$d > \$o/blkid 2>&1; echo \$? >> \$o/blkid
S
  mkdir -p $OUT/$img/root $OUT/$img/unit; chmod 777 $OUT/$img/unit; bash $OUT/run.sh $OUT/$img/root
  unit "${JAIL[@]}" SupplementaryGroups=disk DevicePolicy=closed "DeviceAllow=$DEV r" BindReadOnlyPaths=$DEV BindReadOnlyPaths=$OUT/run.sh:/run.sh BindPaths=$OUT/$img/unit:/out -- bash /run.sh /out
  line=$(printf '%-22s' $img); for t in mmls fsstat fls blkid; do cmp -s $OUT/$img/root/$t $OUT/$img/unit/$t && r="=$(tail -1 $OUT/$img/root/$t)" || r=DIFF; line+=$(printf ' %-6s' "$r"); done
  python3 $H/usbdisk.py detach
  echo "$line image-unchanged=$([[ $s == $(sha256sum $F/$img.img | cut -c1-64) ]] && echo yes || echo NO)"
done

echo "== E: cost (bulk100k)"
DEV=$(disk bulk100k.img); blockdev --setro $DEV
OFF=$(mmls $DEV | awk '$1 ~ /^[0-9]+:$/ && $2 ~ /^[0-9]+:/ {print $3+0; exit}'); A=(); [[ -n $OFF ]] && A=(-o $OFF)
python3 - "$DEV" "${OFF:-}" <<'PY'
import subprocess, sys, time, statistics
dev, off = sys.argv[1], sys.argv[2]; a = ["-o", off] if off else []
jail = ["systemd-run","--quiet","--pipe","--wait","--collect","--service-type=exec"]
props = ["DynamicUser=yes","NoNewPrivileges=yes","PrivateNetwork=yes","RootDirectory=/run/ap0-root","BindReadOnlyPaths=/usr/share/zoneinfo/Europe/Vienna:/etc/localtime","PrivateDevices=yes","BindReadOnlyPaths=/usr",
 "BindReadOnlyPaths=/usr/bin:/bin","BindReadOnlyPaths=/usr/lib:/lib","BindReadOnlyPaths=-/usr/lib64:/lib64","MountAPIVFS=yes",
 "CapabilityBoundingSet=","SupplementaryGroups=disk","DevicePolicy=closed",f"DeviceAllow={dev} r",f"BindReadOnlyPaths={dev}",
 "SystemCallFilter=@system-service","SystemCallErrorNumber=EPERM"]
for p in props: jail += ["-p", p]
for drop in (True, False):
  print("caches dropped" if drop else "warm caches")
  for name, cmd in (("true", ["/usr/bin/true"]), ("mmls", ["mmls", dev]), ("fsstat", ["fsstat", *a, dev]), ("fls", ["fls","-r","-p","-u","-m","/",*a,dev])):
    for label, pre in (("root", []), ("sandbox", jail)):
        ts = []
        for _ in range(3 if name == "fls" else 10):
            subprocess.run("sync; echo 3 > /proc/sys/vm/drop_caches", shell=True) if drop else None
            t = time.perf_counter(); r = subprocess.run([*pre, *(["--"] if pre else []), *cmd], capture_output=True); ts.append(time.perf_counter()-t)
        print(f"{name:7s} {label:8s} median {statistics.median(ts)*1000:8.1f} ms  rc={r.returncode} bytes={len(r.stdout)}")
PY
python3 $H/usbdisk.py detach
rm -rf $ROOTDIR

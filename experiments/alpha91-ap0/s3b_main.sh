#!/usr/bin/env bash
# AP0 probe S3b (root, DEV VM): which restriction hides the device from adb; who can reach a TCP adb server.
set -u
[[ $(hostname) == triagebox-dev ]] || exit 1
pkill -x adb; id tbx-mobile >/dev/null 2>&1 || useradd --system --home-dir /var/lib/ap0-mobile --create-home --shell /usr/sbin/nologin tbx-mobile
python3 /var/tmp/ap0/code/s3_gadget.py android >/tmp/ap0-gadget.log 2>&1 & GP=$!; sleep 2; udevadm settle   # stock udev rule: group plugdev
asm() { systemd-run --quiet --pipe --wait --collect -p User=tbx-mobile -p SupplementaryGroups=plugdev -p NoNewPrivileges=yes -p ProtectSystem=strict -p ReadWritePaths=/var/lib/ap0-mobile -p PrivateTmp=yes -E HOME=/var/lib/ap0-mobile "$@"; }
i=0
for variant in "" "PrivateNetwork=yes" "DevicePolicy=closed|DeviceAllow=char-usb_device rw" "PrivateNetwork=yes|RestrictAddressFamilies=AF_UNIX AF_NETLINK" "PrivateNetwork=yes|DevicePolicy=closed|DeviceAllow=char-usb_device rw"; do
  i=$((i+1)); props=(); IFS='|' read -ra parts <<<"$variant"; for p in "${parts[@]}"; do [[ -n $p ]] && props+=(-p "$p"); done
  install -d -m 0750 -o tbx-mobile -g tbx-mobile /run/ap0-adb$i
  echo "variant $i [${variant:-baseline}]: $(asm "${props[@]}" -p ReadWritePaths=/run/ap0-adb$i -E ADB_SERVER_SOCKET=localfilesystem:/run/ap0-adb$i/sock -- sh -c 'adb start-server >/dev/null 2>&1; sleep 5; adb devices -l | grep TBXSYN || echo NO-DEVICE; adb kill-server' 2>&1 | tr '\n' ' ')"
done
echo "== default TCP server owned by tbx-mobile, asked by nobody"
systemd-run --quiet --collect --unit=ap0-adbsrv -p User=tbx-mobile -p SupplementaryGroups=plugdev -E HOME=/var/lib/ap0-mobile -- sh -c 'adb start-server; sleep 60'
sleep 8; ss -ltnp | grep 5037; echo "asking as nobody:"
setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp adb devices -l 2>&1 | grep -v '^$'
echo "client in its own network namespace (PrivateNetwork=yes):"
systemd-run --quiet --pipe --wait --collect -p DynamicUser=yes -p PrivateNetwork=yes -E HOME=/tmp -- adb devices 2>&1 | grep -v '^$' | head -4
systemctl stop ap0-adbsrv; pkill -x adb
echo "== lockdown pairing store"
ls -ld /var/lib/lockdown 2>&1; grep -rs lockdown /usr/lib/tmpfiles.d/ /var/lib/dpkg/info/usbmuxd.postinst /var/lib/dpkg/info/libimobiledevice*.postinst /usr/lib/systemd/system/usbmuxd.service | head
for p in usbmuxd libimobiledevice-utils; do dpkg -L $p | grep -E "lockdown|tmpfiles"; done; ldd /usr/bin/ifuse | grep -i fuse
kill $GP; wait $GP 2>/dev/null; pkill -x adb; userdel -r tbx-mobile 2>/dev/null; rm -rf /run/ap0-adb* /tmp/ap0-*; echo cleaned

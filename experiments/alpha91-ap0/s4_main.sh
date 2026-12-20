#!/usr/bin/env bash
# AP0 probe S4 (root, DEV VM): can a tightly restricted, socket activated root helper do its job?
set -u
[[ $(hostname) == triagebox-dev ]] || exit 1
C=/opt/ap0-code; H=/opt/tbx-harness/lib
rm -rf $C; install -d -m 0755 $C; cp /var/tmp/ap0/code/s4_*.py $C/; chmod 644 $C/*   # PrivateTmp hides /var/tmp
id tbx-web >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin tbx-web
cat > /run/systemd/system/tbx-helper.socket <<'U'
[Socket]
ListenSequentialPacket=/run/tbx-helper.sock
SocketUser=root
SocketGroup=tbx-web
SocketMode=0660
MaxConnections=8
U
cat > /run/systemd/system/tbx-helper.service <<U
[Service]
ExecStart=/usr/bin/python3 -I $C/s4_helperd.py
RuntimeDirectory=tbx-helper
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SETUID CAP_SETGID
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
PrivateMounts=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service @mount
DevicePolicy=closed
DeviceAllow=block-sd rw
DeviceAllow=block-sr r
DeviceAllow=/dev/fuse rw
MemoryMax=128M
TasksMax=32
U
systemctl daemon-reload; systemctl start tbx-helper.socket
as() { local u=$1; shift; setpriv --reuid=$u --regid=$(id -g $u) --clear-groups /usr/bin/python3 -I $C/s4_client.py "$1"; }
python3 $H/usbdisk.py detach
for img in fat32 ntfs exfat ext4; do
  F=/var/lib/triagebox-fixtures/$img.img; S0=$(sha256sum $F | cut -c1-64)
  DEV=$(python3 $H/usbdisk.py attach $F); N=$(basename $DEV); Q=$(cat /sys/block/$N/diskseq); Z=$(($(cat /sys/block/$N/size)*512))
  P=$(ls /sys/block/$N | grep -c "^$N[0-9]"); part=$([[ $P -gt 0 ]] && echo 1 || echo 0)
  ID="\"device\":\"$N\",\"diskseq\":$Q,\"size\":$Z"
  echo "== $img"
  as tbx-web "[[\"prepare_medium\",{\"cmd\":\"prepare_medium\",$ID}],[\"mount_readonly\",{\"cmd\":\"mount_readonly\",$ID,\"partition\":$part}]]"
  if [[ $img == fat32 ]]; then
    ROOTDISK=sda; RQ=$(cat /sys/block/sda/diskseq); RZ=$(($(cat /sys/block/sda/size)*512))
    echo "== negative requests"
    as tbx-web "[[\"probe\",{\"cmd\":\"probe\"}],[\"system disk\",{\"cmd\":\"prepare_medium\",\"device\":\"sda\",\"diskseq\":$RQ,\"size\":$RZ}],[\"stale diskseq\",{\"cmd\":\"eject\",\"device\":\"$N\",\"diskseq\":$((Q-1)),\"size\":$Z}],[\"wrong size\",{\"cmd\":\"eject\",\"device\":\"$N\",\"diskseq\":$Q,\"size\":1}],[\"path instead of name\",{\"cmd\":\"eject\",\"device\":\"/dev/$N\",\"diskseq\":$Q,\"size\":$Z}],[\"traversal name\",{\"cmd\":\"eject\",\"device\":\"../sda\",\"diskseq\":$Q,\"size\":$Z}],[\"extra field (mount options)\",{\"cmd\":\"mount_readonly\",$ID,\"partition\":1,\"options\":\"rw\"}],[\"unknown command\",{\"cmd\":\"run\"}],[\"oversize\",\"OVERSIZE\"],[\"not an object\",[1,2]]]"
    echo "  other user, not in group:"; as nobody "[[\"probe\",{\"cmd\":\"probe\"}]]"
    echo "  root itself (not the allowed uid):"; /usr/bin/python3 -I $C/s4_client.py '[["probe",{"cmd":"probe"}]]'
    echo "  web user tries systemctl directly:"; setpriv --reuid=tbx-web --regid=tbx-web --clear-groups systemctl --no-ask-password start tbx-helper.service 2>&1 | head -2; setpriv --reuid=tbx-web --regid=tbx-web --clear-groups systemd-run --no-ask-password true 2>&1 | head -1
  fi
  as tbx-web "[[\"eject\",{\"cmd\":\"eject\",$ID}]]"
  python3 $H/usbdisk.py detach
  echo "  image unchanged: $([[ $S0 == $(sha256sum $F | cut -c1-64) ]] && echo yes || echo NO)"
done
echo "== helper state"; systemctl is-active tbx-helper.service; grep -c . <(journalctl -u tbx-helper --no-pager -o cat | grep audit); journalctl -u tbx-helper -p warning --no-pager -o cat | tail -5
systemd-analyze security tbx-helper.service --no-pager 2>/dev/null | tail -1
systemctl stop tbx-helper.socket tbx-helper.service; rm /run/systemd/system/tbx-helper.*; systemctl daemon-reload; userdel tbx-web; rm -rf /run/tbx-helper /opt/ap0-code

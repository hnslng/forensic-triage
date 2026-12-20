#!/usr/bin/env bash
# AP0 (root, DEV VM): build an ARM64 Debian 12 root filesystem (systemd 252) for qemu-system-aarch64.
set -eu
[[ $(hostname) == triagebox-dev ]] || exit 1
export DEBIAN_FRONTEND=noninteractive; W=/var/tmp/ap0-arm; mkdir -p $W
apt-get install -y -q --no-install-recommends qemu-system-arm qemu-user-static binfmt-support debootstrap debian-archive-keyring >/dev/null
systemctl restart systemd-binfmt || true
[[ -e $W/root/etc/os-release ]] || debootstrap --arch=arm64 --variant=minbase \
  --include=linux-image-arm64,systemd,systemd-sysv,udev,kmod,python3,python3-yaml,sleuthkit,ntfs-3g,7zip,zip,exfatprogs,dosfstools,e2fsprogs,util-linux,eject,initramfs-tools \
  bookworm $W/root http://deb.debian.org/debian > $W/debootstrap.log 2>&1 || { tail -30 $W/debootstrap.log; exit 1; }
chroot $W/root dpkg-query -W -f='${Package}=${Version}\n' systemd linux-image-arm64 sleuthkit ntfs-3g 7zip python3
ls $W/root/boot; du -sh $W/root

# ---- put the unchanged probes of this directory and the Alpha 90 code into the guest and boot it
C=$W/root
chroot $C apt-get update -q >/dev/null && chroot $C apt-get install -y -q --no-install-recommends procps zip dbus >/dev/null
rm -rf $C/ap0 $C/var/tmp/ap0 $C/opt/tbx-harness $C/var/lib/triagebox-fixtures $C/var/lib/triagebox-work
install -d -m 0755 $C/ap0 $C/var/tmp/ap0/code $C/opt/tbx-harness/lib $C/var/lib/triagebox-fixtures $C/var/lib/triagebox-work
cp /var/tmp/ap0/in/s5_usbdisk.py $C/opt/tbx-harness/lib/usbdisk.py
rsync_list=$(cd /var/lib/triagebox-fixtures && ls | grep -v bulk)
for f in $rsync_list; do cp -a /var/lib/triagebox-fixtures/$f $C/var/lib/triagebox-fixtures/; done
cp -r /var/tmp/ap0/src/forensic_triage /home/tbxdev/venvs/triage/lib/python3.13/site-packages/{pycdlib,yaml} $C/var/tmp/ap0/code/
cp /var/tmp/ap0/in/*.py /var/tmp/ap0/in/*.sh $C/var/tmp/ap0/code/; chmod -R a+rX $C/var/tmp/ap0 $C/opt/tbx-harness
sed -i 's/ROOTDISK=sda/ROOTDISK=vda/; s|/sys/block/sda/|/sys/block/vda/|g; s/sda\\"/vda\\"/g' $C/var/tmp/ap0/code/s4_main.sh   # guest system disk is vda
sed -i 's|^OTHER=/dev/sda;|OTHER=/dev/vda;|' $C/var/tmp/ap0/code/s1_main.sh
echo triagebox-dev > $C/etc/hostname; ln -sf /usr/share/zoneinfo/Europe/Vienna $C/etc/localtime
cat > $C/ap0/guest.sh <<'G'
cd /var/tmp/ap0/code; export PYTHONUNBUFFERED=1
echo "===== versions"; uname -rm; systemctl --version | head -2; grep -m1 "CPU part" /proc/cpuinfo; cat /proc/cmdline
[ -e /usr/bin/7z ] || ln -s 7zz /usr/bin/7z   # Debian 12 ships 7zz only; the probe scripts call 7z
echo "===== Alpha 90 parser sandbox selftest (released code)"; PYTHONPATH=/var/tmp/ap0/code timeout 300 python3 -m forensic_triage.parser_sandbox selftest
for probe in ${PROBES:-s1_main.sh s2_main.py s4_main.sh}; do echo "===== $probe"; case $probe in *.sh) timeout 900 bash $probe ;; *) timeout 900 python3 $probe ;; esac; echo "[$probe exit $?]"; done
echo "===== done"
G
cat > $C/etc/systemd/system/ap0.service <<'U'
[Unit]
After=multi-user.target dbus.service systemd-udev-settle.service
Requires=dbus.service
[Service]
Type=oneshot
ExecStart=/bin/bash /ap0/guest.sh
StandardOutput=file:/ap0/log.txt
StandardError=inherit
ExecStopPost=/usr/bin/systemctl poweroff
[Install]
WantedBy=multi-user.target
U
ln -sf /etc/systemd/system/ap0.service $C/etc/systemd/system/multi-user.target.wants/ap0.service
rm -f $W/root.img; mke2fs -q -t ext4 -d $C $W/root.img 3G
timeout 2700 qemu-system-aarch64 -M virt -cpu cortex-a53 -smp 2 -m 900 -nographic -no-reboot \
  -kernel $C/boot/vmlinuz-* -initrd $C/boot/initrd.img-* -append "root=/dev/vda rw console=ttyAMA0 panic=1" \
  -drive file=$W/root.img,if=virtio,format=raw -nic none </dev/null > $W/console.log 2>&1 || echo "qemu exit $?"
tail -4 $W/console.log
debugfs -R "cat /ap0/log.txt" $W/root.img 2>/dev/null

#!/bin/bash
set -u
base=/home/vboxuser/firmagent-nvram-variants
rootfs=$base/rootfs
pids=$(pgrep -f 'qemu-arm|/bin/cfmd' || true)
if [ -n "$pids" ]; then
  echo 'jzy137137' | sudo -S -p '' kill -9 $pids 2>/dev/null || true
fi
for m in $(mount | grep -F "$base/" | awk '{print $3}' | sort -r); do
  echo 'jzy137137' | sudo -S -p '' umount -l "$m" 2>/dev/null || true
done
echo 'jzy137137' | sudo -S -p '' rm -rf "$base"
mkdir -p "$base/rootfs"
echo 'jzy137137' | sudo -S -p '' rsync -a -x \
  /home/vboxuser/ac15-rootfs-clean-round39/ "$rootfs/"
echo 'jzy137137' | sudo -S -p '' chown -R vboxuser:vboxuser "$base"
echo 'jzy137137' | sudo -S -p '' mkdir -p \
  "$rootfs/var/etc" "$rootfs/var/media" "$rootfs/var/webroot" \
  "$rootfs/var/run" "$rootfs/var/etc/iproute" "$rootfs/var/etc/upan" \
  "$rootfs/var/ppp" "$rootfs/dev/pts"
echo 'jzy137137' | sudo -S -p '' cp -a "$rootfs/etc_ro/." "$rootfs/etc/"
echo 'jzy137137' | sudo -S -p '' cp -a "$rootfs/webroot_ro/." "$rootfs/webroot/"
echo 'jzy137137' | sudo -S -p '' cp -a /usr/bin/qemu-arm-static \
  "$rootfs/qemu-arm-static"
echo 'jzy137137' | sudo -S -p '' cp -a \
  /home/vboxuser/ac15-shim-assets/libnvram_shim.so \
  "$rootfs/lib/libnvram_shim.so"
echo 'jzy137137' | sudo -S -p '' touch "$rootfs/dev/nvram"
echo 'jzy137137' | sudo -S -p '' chown vboxuser:vboxuser "$rootfs/dev/nvram"
echo 'jzy137137' | sudo -S -p '' bash -c \
  "mountpoint -q $rootfs/proc || mount -t proc proc $rootfs/proc; \
   mountpoint -q $rootfs/sys || mount -t sysfs sysfs $rootfs/sys"
ip link show br0 >/dev/null 2>&1 || \
  echo 'jzy137137' | sudo -S -p '' ip link add br0 type dummy
echo 'jzy137137' | sudo -S -p '' ip addr add 192.168.0.1/24 dev br0 \
  2>/dev/null || true
echo 'jzy137137' | sudo -S -p '' ip link set br0 up
df -h /home/vboxuser | tail -1

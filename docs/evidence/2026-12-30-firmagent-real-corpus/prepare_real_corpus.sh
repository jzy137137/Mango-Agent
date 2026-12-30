#!/bin/bash
set -u
base=/home/vboxuser/firmagent-real-round27
target=${1:-sub_411B48}
for m in $(mount | grep -F "$base/" | awk '{print $3}' | sort -r); do
  echo 'jzy137137' | sudo -S -p '' umount -l "$m" 2>/dev/null || true
done
echo 'jzy137137' | sudo -S -p '' rm -rf "$base"
mkdir -p "$base/reports"
echo 'jzy137137' | sudo -S -p '' rsync -a -x /home/vboxuser/dir615r-work/rootfs/ "$base/rootfs/"
echo 'jzy137137' | sudo -S -p '' cp -a "/home/vboxuser/dir615c2-auto-batch/reports/$target" "$base/reports/"
echo 'jzy137137' | sudo -S -p '' python3 /tmp/patch_real_corpus_dynamic.py "$target"
rootfs_size=$(du -sh "$base/rootfs" | cut -f1)
echo 'jzy137137' | sudo -S -p '' bash -c \
  "mountpoint -q $base/rootfs/proc || mount -t proc proc $base/rootfs/proc; \
   mountpoint -q $base/rootfs/sys || mount -t sysfs sysfs $base/rootfs/sys"
echo "rootfs_size=$rootfs_size"
df -h /home/vboxuser | tail -1

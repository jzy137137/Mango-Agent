#!/bin/bash
set -u
base=/home/vboxuser/firmagent-internal-nvram-macs
rootfs=$base/rootfs
reports=$base/reports
pids=$(pgrep -f 'qemu-arm|/bin/cfmd' || true)
if [ -n "$pids" ]; then
  echo 'jzy137137' | sudo -S -p '' kill -9 $pids 2>/dev/null || true
fi
for m in $(mount | grep -F "$base/" | awk '{print $3}' | sort -r); do
  echo 'jzy137137' | sudo -S -p '' umount -l "$m" 2>/dev/null || true
done
echo 'jzy137137' | sudo -S -p '' rm -rf "$base" /tmp/ac15-reports-extract
mkdir -p "$reports"
echo 'jzy137137' | sudo -S -p '' rsync -a -x \
  /home/vboxuser/ac15-rootfs-clean-round39/ "$rootfs/"
mkdir -p /tmp/ac15-reports-extract
tar xzf /tmp/ac15-reports.tar.gz -C /tmp/ac15-reports-extract
echo 'jzy137137' | sudo -S -p '' cp -a /tmp/ac15-reports-extract/. "$reports/"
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
echo 'jzy137137' | sudo -S -p '' rm -f "$rootfs/dev/nvram" \
  "$rootfs/var/cfm_socket"
echo 'jzy137137' | sudo -S -p '' bash -c \
  "mountpoint -q $rootfs/proc || mount -t proc proc $rootfs/proc; \
   mountpoint -q $rootfs/sys || mount -t sysfs sysfs $rootfs/sys"
ip link show br0 >/dev/null 2>&1 || \
  echo 'jzy137137' | sudo -S -p '' ip link add br0 type dummy
echo 'jzy137137' | sudo -S -p '' ip addr add 192.168.0.1/24 dev br0 \
  2>/dev/null || true
echo 'jzy137137' | sudo -S -p '' ip link set br0 up
python3 - <<'PY'
import json
from pathlib import Path
base = Path("/home/vboxuser/firmagent-internal-nvram-macs")
rootfs = base / "rootfs"
reports = base / "reports"
binary = rootfs / "bin" / "httpd"
patched = 0
for folder in sorted(reports.iterdir()):
    dynamic_path = folder / "dynamic.json"
    if not dynamic_path.is_file():
        continue
    doc = json.loads(dynamic_path.read_text(encoding="utf-8-sig"))
    measurements = doc.setdefault("measurements", {})
    measurements["rootfs"] = str(rootfs)
    measurements["binary"] = str(binary)
    dynamic_path.write_text(
        json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    for stale in ("coverage-feedback.json", "guard-probe.json",
                  "auto-loop.json"):
        item = folder / stale
        if item.exists():
            item.unlink()
    patched += 1
print("patched_dynamic_json", patched)
PY
df -h /home/vboxuser | tail -1

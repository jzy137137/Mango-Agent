#!/bin/bash
set -u
base=/home/vboxuser/firmagent-ac15-search
rootfs=$base/rootfs
reports=$base/reports
pids=$(pgrep -f 'qemu-arm|/bin/cfmd' || true)
if [ -n "$pids" ]; then echo 'jzy137137' | sudo -S -p '' kill -9 $pids 2>/dev/null || true; fi
for m in $(mount | grep -F "$base/" | awk '{print $3}' | sort -r); do
  echo 'jzy137137' | sudo -S -p '' umount -l "$m" 2>/dev/null || true
done
echo 'jzy137137' | sudo -S -p '' rm -rf "$base" /tmp/ac15-cov-extract
mkdir -p "$reports"
echo 'jzy137137' | sudo -S -p '' rsync -a -x /home/vboxuser/ac15-rootfs-clean-round39/ "$rootfs/"
mkdir -p /tmp/ac15-cov-extract
tar xzf /tmp/ac15-reports.tar.gz -C /tmp/ac15-cov-extract ./C0179-a0
echo 'jzy137137' | sudo -S -p '' cp -a /tmp/ac15-cov-extract/C0179-a0 "$reports/"
echo 'jzy137137' | sudo -S -p '' chown -R vboxuser:vboxuser "$base"
python3 - <<'PY'
import json
from pathlib import Path
base = Path("/home/vboxuser/firmagent-ac15-search")
p = base / "reports" / "C0179-a0" / "dynamic.json"
d = json.loads(p.read_text(encoding="utf-8-sig"))
m = d.setdefault("measurements", {})
m["rootfs"] = str(base / "rootfs")
m["binary"] = str(base / "rootfs" / "bin" / "httpd")
p.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
for name in ("coverage-feedback.json", "guard-probe.json", "auto-loop.json"):
    q = p.parent / name
    if q.exists():
        q.unlink()
print("patched", m["rootfs"], m["binary"])
PY
echo 'jzy137137' | sudo -S -p '' mkdir -p "$rootfs/var/etc" "$rootfs/var/media" "$rootfs/var/webroot" "$rootfs/var/run" "$rootfs/var/etc/iproute" "$rootfs/var/etc/upan" "$rootfs/var/ppp" "$rootfs/dev/pts"
echo 'jzy137137' | sudo -S -p '' cp -a "$rootfs/etc_ro/." "$rootfs/etc/"
echo 'jzy137137' | sudo -S -p '' cp -a "$rootfs/webroot_ro/." "$rootfs/webroot/"
echo 'jzy137137' | sudo -S -p '' cp -a /usr/bin/qemu-arm-static "$rootfs/qemu-arm-static"
echo 'jzy137137' | sudo -S -p '' cp -a /home/vboxuser/ac15-shim-assets/libnvram_shim.so "$rootfs/lib/libnvram_shim.so"
echo 'jzy137137' | sudo -S -p '' cp -a /home/vboxuser/ac15-shim-assets/nvram "$rootfs/dev/nvram"
echo 'jzy137137' | sudo -S -p '' bash -c "mountpoint -q $rootfs/proc || mount -t proc proc $rootfs/proc; mountpoint -q $rootfs/sys || mount -t sysfs sysfs $rootfs/sys"
ip link show br0 >/dev/null 2>&1 || echo 'jzy137137' | sudo -S -p '' ip link add br0 type dummy
echo 'jzy137137' | sudo -S -p '' ip addr add 192.168.0.1/24 dev br0 2>/dev/null || true
echo 'jzy137137' | sudo -S -p '' ip link set br0 up
df -h /home/vboxuser | tail -1

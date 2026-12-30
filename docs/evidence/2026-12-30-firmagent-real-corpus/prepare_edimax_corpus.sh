#!/bin/bash
set -u
base=/home/vboxuser/firmagent-real-edimax
target=${1:-formDNSProxyrules}
export TARGET="$target"
for m in $(mount | grep -F "$base/" | awk '{print $3}' | sort -r); do
  echo 'jzy137137' | sudo -S -p '' umount -l "$m" 2>/dev/null || true
done
echo 'jzy137137' | sudo -S -p '' rm -rf "$base"
mkdir -p "$base/reports"
echo 'jzy137137' | sudo -S -p '' rsync -a -x /home/vboxuser/cross-fw/edimax/rootfs/ "$base/rootfs/"
echo 'jzy137137' | sudo -S -p '' cp -a "/home/vboxuser/edimax-auto-batch/reports/$target" "$base/reports/"
echo 'jzy137137' | sudo -S -p '' chown -R vboxuser:vboxuser "$base"
python3 - <<'PY'
import json
import os
from pathlib import Path

base = Path("/home/vboxuser/firmagent-real-edimax")
target = os.environ["TARGET"]
dyn_path = base / "reports" / target / "dynamic.json"
d = json.loads(dyn_path.read_text(encoding="utf-8-sig"))
m = d.setdefault("measurements", {})
m["rootfs"] = str(base / "rootfs")
m["binary"] = str(base / "rootfs" / "bin" / "webs")
dyn_path.write_text(
    json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
for name in ("coverage-feedback.json", "guard-probe.json", "auto-loop.json"):
    path = dyn_path.parent / name
    if path.exists():
        path.unlink()
print("rootfs", m["rootfs"])
print("binary", m["binary"])
print("host", m.get("host"), "port", m.get("port"), "arch", m.get("arch"))
PY
echo 'jzy137137' | sudo -S -p '' bash -c \
  "mountpoint -q $base/rootfs/proc || mount -t proc proc $base/rootfs/proc; \
   mountpoint -q $base/rootfs/sys || mount -t sysfs sysfs $base/rootfs/sys"
echo "rootfs_size=$(du -sh "$base/rootfs" | cut -f1)"
df -h /home/vboxuser | tail -1

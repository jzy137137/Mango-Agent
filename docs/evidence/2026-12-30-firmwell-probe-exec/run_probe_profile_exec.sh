#!/bin/bash
# Reproduce the controlled DIR-615 probe-profile execution on the VM.
set -u
base=/home/vboxuser/firmwell-probe-exec
rootfs=$base/rootfs
echo 'jzy137137' | sudo -S -p '' rm -rf "$base"
mkdir -p "$base"
echo 'jzy137137' | sudo -S -p '' rsync -a -x \
  /home/vboxuser/dir615r-work/rootfs/ "$rootfs/"
echo 'jzy137137' | sudo -S -p '' chown -R vboxuser:vboxuser "$base"
echo 'jzy137137' | sudo -S -p '' mkdir -p "$rootfs/opt/lib"
echo 'jzy137137' | sudo -S -p '' mv "$rootfs/lib/libnvram.so" \
  "$rootfs/opt/lib/libnvram.so"
echo 'jzy137137' | sudo -S -p '' rm -f "$rootfs/lib/libnvram.so"
cd /home/vboxuser/mango-agent || exit 1
python3 -B -m mango.dynamic.runtime_probe_agent --rootfs "$rootfs" \
  --result /tmp/firmwell-probe-exec.json > /tmp/firmwell-probe-exec.log 2>&1
echo 'jzy137137' | sudo -S -p '' env \
  PYTHONPATH=/home/vboxuser/mango-agent PYTHONDONTWRITEBYTECODE=1 \
  python3 -B /tmp/execute_probe_profile.py \
  "$rootfs" /tmp/firmwell-probe-exec.json \
  /tmp/firmwell-probe-exec-result.json
echo 'jzy137137' | sudo -S -p '' ip addr del 192.168.0.50/24 dev br0 \
  2>/dev/null || true

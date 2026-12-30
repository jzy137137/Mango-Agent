#!/bin/bash
set -u
cd /home/vboxuser/mango-agent || exit 1
root=/home/vboxuser/firmagent-real-ac15/rootfs
base=/home/vboxuser/firmagent-real-ac15
target=C0179-a0
seed=2048
dfilter=0x8000..0xefce0
shim='LD_PRELOAD=/lib/libnvram_shim.so'

# Only clean emulator processes belonging to the coverage experiment.
for pid in $(pgrep -f '/qemu-arm-static|/\.mango_qemu' || true); do
  echo 'jzy137137' | sudo -S -p '' kill -9 "$pid" 2>/dev/null || true
done
ip -br addr show br0 | grep -q '192\.168\.0\.1' || {
  echo 'jzy137137' | sudo -S -p '' bash -c \
    'ip link show br0 >/dev/null 2>&1 || ip link add br0 type dummy; \
     ip addr add 192.168.0.1/24 dev br0 2>/dev/null || true; \
     ip link set br0 up'
}

echo "=== cfmd start $(date -u +%FT%TZ) ==="
echo 'jzy137137' | sudo -S -p '' env QEMU_SET_ENV="$shim" \
  chroot "$root" /qemu-arm-static /bin/cfmd \
  > /tmp/ac15-cfmd-coverage.log 2>&1 &
cfmd_pid=$!
ready=0
for _ in $(seq 1 40); do
  if [ -S "$root/var/cfm_socket" ]; then ready=1; break; fi
  sleep 0.5
done
echo "CFMD_PID=$cfmd_pid CFMD_SOCKET=$ready"
if [ "$ready" -ne 1 ]; then
  echo "cfmd did not create /var/cfm_socket"
  tail -20 /tmp/ac15-cfmd-coverage.log 2>/dev/null || true
  exit 2
fi

echo "=== coverage start $(date -u +%FT%TZ) ==="
echo 'jzy137137' | sudo -S -p '' env \
  QEMU_SET_ENV="$shim" \
  PYTHONPATH=/home/vboxuser/mango-agent \
  PYTHONDONTWRITEBYTECODE=1 \
  python3 -B /tmp/run_generic_direct_corpus.py \
  "$base" "$target" "$seed" "$dfilter" Tenda-AC15 keep formSetCfm
rc=$?
echo "COVERAGE_RC=$rc"
for pid in $(pgrep -f '/qemu-arm-static|/\.mango_qemu' || true); do
  echo 'jzy137137' | sudo -S -p '' kill -9 "$pid" 2>/dev/null || true
done
echo "=== done $(date -u +%FT%TZ) ==="
exit "$rc"

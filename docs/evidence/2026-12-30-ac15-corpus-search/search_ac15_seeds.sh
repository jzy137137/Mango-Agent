#!/bin/bash
set -u
base=/home/vboxuser/firmagent-ac15-search
rootfs=$base/rootfs
log=/tmp/ac15-corpus-search.log
echo "=== search start $(date -u +%FT%TZ) ===" > "$log"
for seed in 64 200 512 1024 2048; do
  echo "=== seed $seed $(date -u +%FT%TZ) ===" >> "$log"
  pids=$(pgrep -f 'qemu-arm|/bin/cfmd' || true)
  if [ -n "$pids" ]; then echo 'jzy137137' | sudo -S -p '' kill -9 $pids 2>/dev/null || true; fi
  rm -f "$rootfs/var/cfm_socket"
  echo 'jzy137137' | sudo -S -p '' env QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so chroot "$rootfs" /qemu-arm-static /bin/cfmd > "/tmp/ac15-search-cfmd-$seed.log" 2>&1 &
  ready=0
  for _ in $(seq 1 40); do
    if [ -S "$rootfs/var/cfm_socket" ]; then ready=1; break; fi
    sleep 0.5
  done
  if [ "$ready" -ne 1 ]; then
    echo "seed $seed: cfmd socket not ready" | tee -a "$log"
    continue
  fi
  echo 'jzy137137' | sudo -S -p '' env \
    QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so \
    PYTHONPATH=/home/vboxuser/mango-agent PYTHONDONTWRITEBYTECODE=1 \
    python3 -B /tmp/run_generic_direct_corpus.py \
    "$base" C0179-a0 "$seed" 0x8000..0xefce0 Tenda-AC15 keep formSetCfm \
    > "/tmp/ac15-search-$seed.log" 2>&1
  cp /tmp/firmagent-generic-summary.json "/tmp/ac15-search-$seed-summary.json" 2>/dev/null || true
  cp /tmp/firmagent-generic-result.json "/tmp/ac15-search-$seed-result.json" 2>/dev/null || true
  python3 - "$seed" >> "$log" <<'PY'
import json
import sys
from pathlib import Path
p = Path("/tmp/ac15-search-%s-summary.json" % sys.argv[1])
try:
    d = json.loads(p.read_text(encoding="utf-8"))
except Exception as exc:
    print("seed", sys.argv[1], "summary error", exc)
    raise SystemExit
print("seed", sys.argv[1], {k: d.get(k) for k in (
    "positive", "attempts", "generations_attempted", "corpus_size",
    "coverage_total", "new_coverage", "base_error", "elapsed_s")})
PY
  if python3 - "$seed" <<'PY'
import json
import sys
from pathlib import Path
p = Path("/tmp/ac15-search-%s-summary.json" % sys.argv[1])
try:
    d = json.loads(p.read_text(encoding="utf-8"))
except Exception:
    sys.exit(1)
sys.exit(0 if d.get("positive") else 1)
PY
  then
    echo "CORPUS_POSITIVE seed=$seed" | tee -a "$log"
    exit 0
  fi
done
echo "NO_CORPUS_POSITIVE" | tee -a "$log"

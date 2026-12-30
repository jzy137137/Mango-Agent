#!/bin/bash
set -u
for target in sub_411B48 sub_411EC4; do
  for seed in 64 200 512 1024 2048; do
    echo "=== TRY $target $seed $(date -u +%FT%TZ)"
    bash /tmp/prepare_real_corpus.sh "$target" \
      > "/tmp/prepare-$target-$seed.log" 2>&1 || true
    bash /tmp/run_generic_direct_corpus.sh \
      /home/vboxuser/firmagent-real-round27 "$target" "$seed" \
      0x400000..0x46b0e3 DLink-DIR615-C2 none \
      > "/tmp/generic-$target-$seed.log" 2>&1
    rc=$?
    cp /tmp/firmagent-generic-summary.json \
      "/tmp/generic-$target-$seed-summary.json" 2>/dev/null || true
    cp /tmp/firmagent-generic-result.json \
      "/tmp/generic-$target-$seed-result.json" 2>/dev/null || true
    echo "TRY_RC=$rc target=$target seed=$seed"
    grep -aE '"status"|"positive"|"attempts"|"generations_attempted"|"corpus_size"|"new_coverage"|"pre_requests_used"|"elapsed_s"' \
      "/tmp/generic-$target-$seed-summary.json" 2>/dev/null || true
    python3 - "$target" "$seed" <<'PY'
import json
import sys
from pathlib import Path

p = Path(f"/tmp/generic-{sys.argv[1]}-{sys.argv[2]}-summary.json")
try:
    d = json.loads(p.read_text(encoding="utf-8"))
except Exception:
    sys.exit(1)
gens = d.get("generations_attempted") or []
if max(gens or [0]) > 1 and int(d.get("attempts") or 0) > 1:
    print("MULTIGEN", d.get("target_function"), "seed", d.get("seed_length"),
          "generations", gens, "attempts", d.get("attempts"))
    sys.exit(0)
sys.exit(1)
PY
    if [ $? -eq 0 ]; then
      echo "MULTIGEN_FOUND target=$target seed=$seed"
      exit 0
    fi
  done
done
echo NO_MULTIGEN_FOUND

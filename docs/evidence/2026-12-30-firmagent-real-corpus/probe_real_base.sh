#!/bin/bash
set -u
for target in sub_411B48 sub_411EC4; do
  for seed in 512 200 64; do
    echo "=== TRY $target $seed $(date -u +%FT%TZ)"
    bash /tmp/prepare_real_corpus.sh "$target" > "/tmp/prepare-$target-$seed.log" 2>&1 || true
    bash /tmp/run_direct_corpus.sh "$target" "$seed" \
      > "/tmp/firmagent-direct-$target-$seed.log" 2>&1
    rc=$?
    cp /tmp/firmagent-direct-summary.json \
      "/tmp/firmagent-direct-$target-$seed-summary.json" 2>/dev/null || true
    cp /tmp/firmagent-direct-result.json \
      "/tmp/firmagent-direct-$target-$seed-result.json" 2>/dev/null || true
    echo "TRY_RC=$rc target=$target seed=$seed"
    grep -aE '"status"|"positive"|"attempts"|"base_error"|"elapsed_s"|"corpus_size"' \
      "/tmp/firmagent-direct-$target-$seed-summary.json" 2>/dev/null || true
    if grep -qE '"attempts": [1-9]' \
        "/tmp/firmagent-direct-$target-$seed-summary.json" 2>/dev/null; then
      echo "CORPUS_BASE_OK target=$target seed=$seed"
      exit 0
    fi
  done
done
echo NO_NONCRASH_BASE

#!/bin/bash
set -u
cd /home/vboxuser/mango-agent || exit 1
echo "=== start $(date -u +%FT%TZ) ==="
echo 'jzy137137' | sudo -S -p '' env \
  MANGO_PROBE_ASSET_ROOTS=/home/vboxuser/ac15-shim-assets \
  PYTHONPATH=/home/vboxuser/mango-agent \
  PYTHONDONTWRITEBYTECODE=1 \
  python3 -B /tmp/ac15_cached_discovery_pipeline.py
rc=$?
echo "PIPELINE_RC=$rc END $(date -u +%FT%TZ)"
exit "$rc"

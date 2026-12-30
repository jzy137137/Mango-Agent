#!/bin/bash
set -u
cd /home/vboxuser/mango-agent || exit 1
target=${1:-sub_411B48}
seed=${2:-1024}
echo "=== start $(date -u +%FT%TZ) target=$target seed=$seed ==="
echo 'jzy137137' | sudo -S -p '' env \
  PYTHONPATH=/home/vboxuser/mango-agent \
  PYTHONDONTWRITEBYTECODE=1 \
  python3 -B /tmp/run_direct_corpus.py "$target" "$seed"
rc=$?
echo "DIRECT_RC=$rc END $(date -u +%FT%TZ)"
exit "$rc"

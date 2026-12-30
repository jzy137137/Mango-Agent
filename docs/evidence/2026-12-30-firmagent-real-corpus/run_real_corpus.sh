#!/bin/bash
cd /home/vboxuser/mango-agent || exit 1
echo "=== start $(date -u +%FT%TZ) ==="
echo 'jzy137137' | sudo -S -p '' env \
  PYTHONPATH=/home/vboxuser/mango-agent \
  PYTHONDONTWRITEBYTECODE=1 \
  python3 -B /tmp/run_real_corpus.py "${1:-sub_411B48}"
rc=$?
echo "RUN_RC=$rc END $(date -u +%FT%TZ)"
exit "$rc"

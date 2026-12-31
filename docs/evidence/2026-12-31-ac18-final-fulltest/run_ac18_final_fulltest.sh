#!/bin/bash
set -u
cd /home/vboxuser/mango-agent || exit 1
echo "AC18_FINAL_START $(date -u +%FT%TZ)"
echo 'jzy137137' | sudo -S -p '' env PYTHONPATH=/home/vboxuser/mango-agent \
  PYTHONDONTWRITEBYTECODE=1 python3 -B /tmp/ac18_final_fulltest.py \
  > /tmp/ac18-final-fulltest.log 2>&1
rc=$?
echo "AC18_FINAL_RC=$rc END $(date -u +%FT%TZ)"
tail -80 /tmp/ac18-final-fulltest.log
exit "$rc"

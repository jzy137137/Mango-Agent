#!/bin/bash
set -u
cd /home/vboxuser/mango-agent || exit 1
base=${1:?base}
target=${2:?target}
seed=${3:?seed}
dfilter=${4:?dfilter}
firmware=${5:?firmware}
pre_mode=${6:-keep}
function_name=${7:-$target}
echo "=== start $(date -u +%FT%TZ) base=$base target=$target seed=$seed pre=$pre_mode ==="
echo 'jzy137137' | sudo -S -p '' env \
  PYTHONPATH=/home/vboxuser/mango-agent \
  PYTHONDONTWRITEBYTECODE=1 \
  python3 -B /tmp/run_generic_direct_corpus.py \
  "$base" "$target" "$seed" "$dfilter" "$firmware" "$pre_mode" "$function_name"
rc=$?
echo "GENERIC_RC=$rc END $(date -u +%FT%TZ)"
exit "$rc"

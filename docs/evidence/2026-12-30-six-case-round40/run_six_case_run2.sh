#!/bin/bash
set -u
cd /home/vboxuser/mango-agent || exit 1
base=/home/vboxuser/sprint-six-case-round40-run2
rm -rf "$base"
mkdir -p "$base/logs"
for id in dir615c2-303 r32-110b02 m60-112b01 dir816l-206 edimax-br6478ac-v2 m32-111b02; do
  echo "START $id $(date -u +%FT%TZ)"
  echo 'jzy137137' | sudo -S -p '' python3 -B -m mango.dynamic.case_runner \
    "cases/$id.json" --workdir "$base/$id" > "$base/logs/$id.log" 2>&1
  rc=$?
  echo "$id rc=$rc"
  echo "END $id $(date -u +%FT%TZ)"
done
echo ALL_DONE

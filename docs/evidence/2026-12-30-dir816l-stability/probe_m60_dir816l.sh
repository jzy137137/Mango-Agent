#!/bin/bash
set -u
cd /home/vboxuser/mango-agent || exit 1
base=/home/vboxuser/sprint-dir816l-seq
echo 'jzy137137' | sudo -S -p '' rm -rf "$base"
mkdir -p "$base/logs"

echo "=== PRE $(date -u +%FT%TZ) ==="
ss -ltnup 2>/dev/null | grep -E '192\.168\.0\.1|:80 |:49152|:1900' | head -20 || true
ps -eo pid,etime,cmd | grep -E 'qemu-(arm|aarch64|mips|mipsel)|binfmt-P' | grep -v grep | head -12 || true
ip -br addr show br0 2>/dev/null || true

echo "=== M60 $(date -u +%FT%TZ) ==="
echo 'jzy137137' | sudo -S -p '' python3 -m mango.dynamic.case_runner \
  cases/m60-112b01.json --workdir "$base/m60-112b01" \
  > "$base/logs/m60-112b01.log" 2>&1
echo "M60_RC=$? END $(date -u +%FT%TZ)"

echo "=== POST-M60 $(date -u +%FT%TZ) ==="
ss -ltnup 2>/dev/null | grep -E '192\.168\.0\.1|:80 |:49152|:1900' | head -20 || true
ps -eo pid,etime,cmd | grep -E 'qemu-(arm|aarch64|mips|mipsel)|binfmt-P' | grep -v grep | head -20 || true
ip -br addr show br0 2>/dev/null || true

cat > /tmp/dir816l_boot_probe.py <<'PY'
import os
import sys
import time
import urllib.request

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import case_runner

case, _ = case_runner.load_case("cases/dir816l-206.json")
print("BOOT_START", time.strftime("%FT%TZ", time.gmtime()), flush=True)
t0 = time.monotonic()
proc = None
try:
    proc = case_runner._boot_dir816l(
        case, log=lambda *a: print(*a, flush=True))
    print("BOOT_SECONDS", round(time.monotonic() - t0, 1), flush=True)
    print("PROC_POLL", proc.poll(), flush=True)
    os.system(
        "ss -ltnup 2>/dev/null | grep -E '192\\.168\\.0\\.1|:80 |:49152|:1900' "
        "| head -20")
    os.system(
        "ps -eo pid,etime,cmd | grep -E 'mips-binfmt-P|qemu-binfmt|httpd' "
        "| grep -v grep | head -20")
    for index in range(3):
        try:
            with urllib.request.urlopen(
                    "http://192.168.0.1/", timeout=3) as response:
                body = response.read()
                print("HTTP", index, response.status, len(body), flush=True)
        except Exception as exc:  # noqa: BLE001
            print("HTTP_ERR", index, type(exc).__name__, str(exc), flush=True)
        time.sleep(1)
except Exception as exc:  # noqa: BLE001
    print("BOOT_EXC", type(exc).__name__, str(exc), flush=True)
    print("BOOT_SECONDS", round(time.monotonic() - t0, 1), flush=True)
finally:
    try:
        case_runner._stop_dir816l(
            log=lambda *a: print(*a, flush=True), proc=proc)
    except Exception as exc:  # noqa: BLE001
        print("STOP_EXC", type(exc).__name__, str(exc), flush=True)
PY

echo "=== DIR816L BOOT PROBE $(date -u +%FT%TZ) ==="
cd /home/vboxuser/mango-agent || exit 1
echo 'jzy137137' | sudo -S -p '' env PYTHONPATH=/home/vboxuser/mango-agent \
  python3 -B /tmp/dir816l_boot_probe.py \
  > "$base/logs/dir816l-boot-probe.log" 2>&1
echo "BOOT_PROBE_RC=$? END $(date -u +%FT%TZ)"
echo "=== POST-PROBE $(date -u +%FT%TZ) ==="
ss -ltnup 2>/dev/null | grep -E '192\.168\.0\.1|:80 |:49152|:1900' | head -20 || true
ps -eo pid,etime,cmd | grep -E 'qemu-(arm|aarch64|mips|mipsel)|binfmt-P' | grep -v grep | head -20 || true
echo "=== PROBE LOG ==="
cat "$base/logs/dir816l-boot-probe.log"
echo "=== DONE $(date -u +%FT%TZ) ==="

#!/bin/sh
# AC15 offline observation environment setup.
# This script is executed as root by the offline runner, with the extracted
# target rootfs at $MANGO_ROOTFS and a private work directory at $MANGO_WORK.
set -eu

R="${MANGO_ROOTFS:?MANGO_ROOTFS is required}"
W="${MANGO_WORK:?MANGO_WORK is required}"
HOST="${MANGO_HOST:-192.168.0.1}"

mkdir -p "$W" "$R/proc" "$R/sys"

# The minimal unpacked rootfs may not carry device nodes; the runtime needs a
# few standard character devices even when the service is started with qemu.
for spec in "null c 1 3" "zero c 1 5" "urandom c 1 9" "tty c 5 0" "console c 5 1"; do
    set -- $spec
    if [ ! -e "$R/dev/$1" ]; then
        mkdir -p "$R/dev"
        mknod "$R/dev/$1" "$2" "$3" "$4" 2>/dev/null || true
    fi
done
chmod 666 "$R/dev/null" "$R/dev/zero" "$R/dev/urandom" "$R/dev/tty" 2>/dev/null || true

# Compact the flat NVRAM while cfmd/httpd are stopped.  Only the extracted
# rootfs is modified; the input rootfs archive stays untouched.
python3 - "$R" "$W" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
work = Path(sys.argv[2])
nvram = root / "dev" / "nvram"
if not nvram.is_file():
    raise SystemExit("nvram missing")
data = nvram.read_bytes()
values = {}
order = []
invalid = 0
for part in data.split(b"\0"):
    if not part:
        continue
    if b"=" not in part:
        invalid += 1
        continue
    key, value = part.split(b"=", 1)
    if not key or any(ch < 33 or ch > 126 for ch in key):
        invalid += 1
        continue
    if key not in values:
        order.append(key)
    values[key] = value
out = b"\0".join(key + b"=" + values[key] for key in order) + b"\0"
if len(out) > 262144:
    raise SystemExit(f"compacted nvram still {len(out)} > cap")
(work / "nvram-original.bin").write_bytes(data)
nvram.write_bytes(out)
print(f"nvram compacted: {len(data)} -> {len(out)} bytes, "
      f"{len(values)} keys, {invalid} invalid fragments")
PY

if ! mountpoint -q "$R/proc"; then
    mount -t proc proc "$R/proc"
fi
if ! mountpoint -q "$R/sys"; then
    mount --bind /sys "$R/sys"
fi

if ! ip link show br0 >/dev/null 2>&1; then
    ip link add br0 type dummy
fi
ip addr add "$HOST/24" dev br0 2>/dev/null || true
ip link set br0 up

rm -f "$R/var/cfm_socket"
cd "$R"
nohup env QEMU_SET_ENV="${QEMU_SET_ENV:-LD_PRELOAD=/lib/libnvram_shim.so}" \
    chroot "$R" /bin/cfmd > "$W/cfmd.log" 2>&1 &
CFM=$!
echo "$CFM" > "$W/cfmd.pid"

i=0
while [ "$i" -lt 30 ]; do
    if [ -S "$R/var/cfm_socket" ]; then
        break
    fi
    if ! kill -0 "$CFM" 2>/dev/null; then
        echo "cfmd exited before creating its socket" >&2
        tail -n 30 "$W/cfmd.log" >&2 || true
        exit 1
    fi
    sleep 1
    i=$((i + 1))
done
if [ ! -S "$R/var/cfm_socket" ]; then
    echo "cfmd socket timeout" >&2
    tail -n 30 "$W/cfmd.log" >&2 || true
    exit 1
fi
sleep 2

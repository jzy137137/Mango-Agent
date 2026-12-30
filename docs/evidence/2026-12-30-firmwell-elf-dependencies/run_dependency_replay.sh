#!/bin/bash
# Reproduce the controlled DIR-615 loader replay on the VM.
set -u
base=/home/vboxuser/firmwell-dep-test
rootfs=$base/rootfs
echo 'jzy137137' | sudo -S -p '' rm -rf "$base"
mkdir -p "$base"
echo 'jzy137137' | sudo -S -p '' rsync -a -x \
  /home/vboxuser/dir615r-work/rootfs/ "$rootfs/"
echo 'jzy137137' | sudo -S -p '' chown -R vboxuser:vboxuser "$base"
echo 'jzy137137' | sudo -S -p '' mkdir -p "$rootfs/opt/lib"
echo 'jzy137137' | sudo -S -p '' mv "$rootfs/lib/libnvram.so" \
  "$rootfs/opt/lib/libnvram.so"
echo 'jzy137137' | sudo -S -p '' rm -f "$rootfs/lib/libnvram.so"
python3 -B - <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import elf_dependencies
root = Path("/home/vboxuser/firmwell-dep-test/rootfs")
audit = elf_dependencies.audit_rootfs(root, ["/sbin/httpd"])
steps = elf_dependencies.missing_dependency_steps(
    root, ["/lib/libnvram.so"])
out = {"audit_before": audit, "steps": steps}
Path("/tmp/firmwell-dep-steps.json").write_text(
    json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(out, ensure_ascii=True, indent=2))
PY
set +e
echo 'jzy137137' | sudo -S -p '' timeout 3 chroot "$rootfs" \
  /qemu-mips-static /sbin/httpd > /tmp/firmwell-dep-before.out 2>&1
before_rc=$?
echo 'jzy137137' | sudo -S -p '' ln -s /opt/lib/libnvram.so \
  "$rootfs/lib/libnvram.so"
echo 'jzy137137' | sudo -S -p '' timeout 3 chroot "$rootfs" \
  /qemu-mips-static /sbin/httpd > /tmp/firmwell-dep-after.out 2>&1
after_rc=$?
set -e
echo "before_rc=$before_rc after_rc=$after_rc"
tail -20 /tmp/firmwell-dep-before.out 2>/dev/null || true
tail -20 /tmp/firmwell-dep-after.out 2>/dev/null || true

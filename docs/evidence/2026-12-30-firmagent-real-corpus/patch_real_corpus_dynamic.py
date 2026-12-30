import json
import sys
from pathlib import Path


base = Path("/home/vboxuser/firmagent-real-round27")
target = sys.argv[1] if len(sys.argv) > 1 else "sub_411B48"
dyn_path = base / "reports" / target / "dynamic.json"
d = json.loads(dyn_path.read_text(encoding="utf-8-sig"))
m = d.setdefault("measurements", {})
m["rootfs"] = str(base / "rootfs")
m["binary"] = str(base / "rootfs" / "sbin" / "httpd")
dyn_path.write_text(
    json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
for name in ("coverage-feedback.json", "guard-probe.json", "auto-loop.json"):
    path = dyn_path.parent / name
    if path.exists():
        path.unlink()
print("rootfs", m["rootfs"])
print("binary", m["binary"])
print("host", m.get("host"), "port", m.get("port"), "arch", m.get("arch"))

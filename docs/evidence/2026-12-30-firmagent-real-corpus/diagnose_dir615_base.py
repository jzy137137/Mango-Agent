import json
import sys
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import dynamic_coverage

base = Path("/home/vboxuser/firmagent-real-round27")
d = json.loads((base / "reports" / "sub_411EC4" / "dynamic.json").read_text(
    encoding="utf-8-sig"))
m = d["measurements"]
request = None
for item in d.get("results") or []:
    if item.get("function") != "sub_411EC4":
        continue
    for row in item.get("rows") or []:
        req = row.get("req") or {}
        if len(str(req.get("value") or "")) == 1024:
            request = req
            break
if request is None:
    raise SystemExit("request not found")
for label, pre in (("with_pre", m.get("pre_requests")), ("no_pre", None)):
    result = dynamic_coverage.collect_for_request(
        request, arch=m["arch"], rootfs=m["rootfs"], binary=m["binary"],
        host=m["host"], port=int(m["port"]),
        timeout=float(m.get("timeout") or 8.0), dfilter="0x400000..0x46b0e3",
        pre_requests=pre)
    print(label, {
        k: result.get(k)
        for k in ("ok", "ready", "cookie", "sent", "error", "exit", "lines")
    })
    print("stderr_tail", result.get("stderr_tail", "")[-800:])

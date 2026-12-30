import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import dynamic_coverage


path = Path(sys.argv[1])
started = time.monotonic()
raw = path.read_bytes()
text = raw.decode("latin-1", "replace")
pcs = dynamic_coverage.parse_pcs(text)
edges = dynamic_coverage.parse_edges(text)
summary = {
    "schema": "mango-real-qemu-edge-trace/1",
    "trace_path": str(path),
    "bytes": len(raw),
    "lines": text.count("\n"),
    "unique_pcs": len(pcs),
    "unique_edges": len(edges),
    "sample_edges": [
        [f"0x{old:x}", f"0x{pc:x}"] for old, pc in sorted(edges)[:12]
    ],
    "trace_head": text.splitlines()[:6],
    "elapsed_s": round(time.monotonic() - started, 2),
    "note": (
        "Real QEMU -d exec,nochain trace from a static ARM /bin/true under "
        "the AC15 rootfs. Edge pairs group by Trace stream; not a firmware "
        "verdict or taint proof."),
}
out = Path("/tmp/real-edge-trace-summary.json")
out.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
               encoding="utf-8")
print(json.dumps(summary, ensure_ascii=True, indent=2))

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import request_fuzzer


BASE = Path(sys.argv[1])
TARGET = sys.argv[2]
SEED_LENGTH = int(sys.argv[3])
DFILTER = sys.argv[4]
FIRMWARE = sys.argv[5]
PRE_MODE = sys.argv[6] if len(sys.argv) > 6 else "keep"
FUNCTION = sys.argv[7] if len(sys.argv) > 7 else TARGET
FOLDER = BASE / "reports" / TARGET
SUMMARY = Path("/tmp/firmagent-generic-summary.json")
RESULT = Path("/tmp/firmagent-generic-result.json")

summary = {
    "schema": "mango-firmagent-generic-real-corpus/1",
    "folder": str(FOLDER),
    "target_function": FUNCTION,
    "folder_name": TARGET,
    "seed_length": SEED_LENGTH,
    "firmware": FIRMWARE,
    "dfilter": DFILTER,
    "max_candidates": 64,
    "max_generations": 3,
    "max_corpus": 8,
    "max_length": 4096,
    "pre_requests_mode": PRE_MODE,
    "note": ("Real qemu coverage/corpus run from a selected no-crash row of "
             "a real dynamic chain. Not a vulnerability verdict or precision "
             "claim."),
}
started = time.monotonic()
try:
    dynamic = json.loads((FOLDER / "dynamic.json").read_text(encoding="utf-8"))
    m = dynamic.get("measurements") or {}
    request = None
    chain_index = None
    for item in dynamic.get("results") or []:
        if str(item.get("function") or "").lower() != FUNCTION.lower():
            continue
        for row in item.get("rows") or []:
            req = row.get("req") or {}
            res = row.get("result") or {}
            if len(str(req.get("value") or "")) == SEED_LENGTH \
                    and res.get("status") == "no-crash":
                request = req
                chain_index = item.get("chain_index")
                break
        if request:
            break
    if request is None:
        raise RuntimeError(
            f"no no-crash {SEED_LENGTH}B row for {FUNCTION} in dynamic.json")
    summary.update({
        "arch": m.get("arch"),
        "host": m.get("host"),
        "port": m.get("port"),
        "rootfs": m.get("rootfs"),
        "binary": m.get("binary"),
        "chain_index": chain_index,
        "request_path": request.get("path"),
        "request_param": request.get("param"),
        "pre_requests_available": bool(m.get("pre_requests")),
    })
    pre_requests = None if PRE_MODE == "none" else m.get("pre_requests")
    pre_requests = None if PRE_MODE == "none" else m.get("pre_requests")
    summary["pre_requests_used"] = bool(pre_requests)
    result = request_fuzzer.fuzz_request(
        request, arch=str(m.get("arch") or "mipsel"),
        rootfs=str(m["rootfs"]), binary=str(m["binary"]),
        host=str(m.get("host") or "127.0.0.1"), port=int(m.get("port") or 80),
        bootstrap_path=m.get("bootstrap_path"),
        timeout=float(m.get("timeout") or 4.0),
        dfilter=DFILTER, pre_requests=pre_requests,
        max_candidates=64, max_generations=3, max_corpus=8,
        max_length=4096, log=print)
    RESULT.write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    summary.update({
        "status": "ok",
        "positive": bool(result.get("positive")),
        "base_error": result.get("error"),
        "attempts": len(result.get("attempts") or []),
        "generations_attempted": sorted({
            int(attempt.get("generation") or 0)
            for attempt in result.get("attempts") or []
            if str(attempt.get("generation", "")).isdigit()
        }),
        "corpus_size": len(result.get("corpus") or []),
        "coverage_total": result.get("coverage_total"),
        "new_coverage": result.get("new_coverage"),
        "positive_attempts": result.get("positive_attempts"),
    })
except Exception as exc:  # noqa: BLE001
    summary["status"] = "error"
    summary["error"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["elapsed_s"] = round(time.monotonic() - started, 1)
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    SUMMARY.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

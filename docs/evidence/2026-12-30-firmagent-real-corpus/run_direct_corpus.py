import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import request_fuzzer


BASE = Path("/home/vboxuser/firmagent-real-round27")
TARGET = sys.argv[1] if len(sys.argv) > 1 else "sub_411B48"
SEED_LENGTH = int(sys.argv[2]) if len(sys.argv) > 2 else 1024
FOLDER = BASE / "reports" / TARGET
SUMMARY = Path("/tmp/firmagent-direct-summary.json")
RESULT = Path("/tmp/firmagent-direct-result.json")

summary = {
    "schema": "mango-firmagent-direct-real-corpus/1",
    "folder": str(FOLDER),
    "target_function": TARGET,
    "seed_length": SEED_LENGTH,
    "firmware": "D-Link DIR-615 C2 3.03RUB21beta06",
    "arch": "mips",
    "dfilter": "0x400000..0x46b0e3",
    "max_candidates": 24,
    "max_generations": 3,
    "max_corpus": 8,
    "max_length": 4096,
    "note": ("Real qemu coverage/corpus run from a selected no-crash row of "
             "a real DIR-615 dynamic chain. Seed was selected after the "
             "2048B coverage base currently crashes. Not a vulnerability "
             "verdict or precision claim."),
}
started = time.monotonic()
try:
    dynamic = json.loads((FOLDER / "dynamic.json").read_text(encoding="utf-8"))
    m = dynamic.get("measurements") or {}
    request = None
    for item in dynamic.get("results") or []:
        if str(item.get("function") or "").lower() != TARGET.lower():
            continue
        for row in item.get("rows") or []:
            req = row.get("req") or {}
            res = row.get("result") or {}
            if len(str(req.get("value") or "")) == SEED_LENGTH \
                    and res.get("status") == "no-crash":
                request = req
                break
        if request:
            break
    if request is None:
        raise RuntimeError(
            f"no no-crash {SEED_LENGTH}B row for {TARGET} in dynamic.json")
    summary["request_path"] = request.get("path")
    summary["request_param"] = request.get("param")
    summary["pre_requests"] = bool(m.get("pre_requests"))
    result = request_fuzzer.fuzz_request(
        request, arch=str(m.get("arch") or "mips"),
        rootfs=str(m["rootfs"]), binary=str(m["binary"]),
        host=str(m.get("host") or "192.168.0.1"), port=int(m.get("port") or 80),
        bootstrap_path=m.get("bootstrap_path"), timeout=float(m.get("timeout") or 8.0),
        dfilter="0x400000..0x46b0e3", pre_requests=m.get("pre_requests"),
        max_candidates=24, max_generations=3, max_corpus=8,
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

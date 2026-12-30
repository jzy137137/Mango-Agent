import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import request_fuzzer


BASE = Path("/home/vboxuser/firmagent-ac15-search")
FOLDER = BASE / "reports" / "C0179-a0"
FUNCTION = "formSetCfm"
SEED_LENGTH = 2048
DFILTER = "0x8000..0xefce0"
SUMMARY = Path("/tmp/ac15-edge-corpus-summary.json")
RESULT = Path("/tmp/ac15-edge-corpus-result.json")

summary = {
    "schema": "mango-ac15-edge-corpus/1",
    "folder": str(FOLDER),
    "function": FUNCTION,
    "seed_length": SEED_LENGTH,
    "dfilter": DFILTER,
    "guard_field_limit": 8,
    "max_candidates": 64,
    "max_generations": 3,
    "max_corpus": 8,
    "max_length": 4096,
    "runtime_assisted": True,
    "note": (
        "Real qemu edge-coverage corpus run on the AC15 no-crash base row "
        "with guard-field mutation. Not strict, not a new vulnerability "
        "claim, and not a fresh LLM run."),
}
started = time.monotonic()
try:
    dynamic = json.loads(
        (FOLDER / "dynamic.json").read_text(encoding="utf-8"))
    m = dynamic.get("measurements") or {}
    request = None
    chain_index = None
    for item in dynamic.get("results") or []:
        if str(item.get("function") or "").lower() != FUNCTION.lower():
            continue
        for row in item.get("rows") or []:
            req = row.get("req") or {}
            res = row.get("result") or {}
            if (len(str(req.get("value") or "")) == SEED_LENGTH
                    and res.get("status") == "no-crash"):
                request = req
                chain_index = item.get("chain_index")
                break
        if request:
            break
    if request is None:
        raise RuntimeError(f"no no-crash {SEED_LENGTH}B row")
    report = json.loads((FOLDER / "report.json").read_text(encoding="utf-8"))
    pre_requests = m.get("pre_requests") or None
    summary.update({
        "arch": m.get("arch"),
        "host": m.get("host"),
        "port": m.get("port"),
        "rootfs": m.get("rootfs"),
        "binary": m.get("binary"),
        "chain_index": chain_index,
        "request_path": request.get("path"),
        "request_param": request.get("param"),
        "pre_requests_used": bool(pre_requests),
    })
    result = request_fuzzer.fuzz_request(
        request, arch=str(m.get("arch") or "mipsel"),
        rootfs=str(m["rootfs"]), binary=str(m["binary"]),
        host=str(m.get("host") or "127.0.0.1"), port=int(m.get("port") or 80),
        bootstrap_path=m.get("bootstrap_path"),
        timeout=float(m.get("timeout") or 4.0),
        dfilter=DFILTER, pre_requests=pre_requests,
        max_candidates=64, max_generations=3, max_corpus=8,
        max_length=4096, report=report, guard_field_limit=8,
        log=print)
    RESULT.write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    attempts = result.get("attempts") or []
    summary.update({
        "status": "ok",
        "positive": bool(result.get("positive")),
        "base": result.get("base"),
        "base_error": result.get("error"),
        "guard_field_error": result.get("guard_field_error"),
        "attempts": len(attempts),
        "generations_attempted": sorted({
            int(attempt.get("generation") or 0)
            for attempt in attempts
            if str(attempt.get("generation", "")).isdigit()
        }),
        "guard_field_attempts": sum(
            1 for attempt in attempts
            if attempt.get("operator") == "guard_field"),
        "corpus_size": len(result.get("corpus") or []),
        "coverage_total": result.get("coverage_total"),
        "new_coverage": result.get("new_coverage"),
        "edge_coverage_total": result.get("edge_coverage_total"),
        "new_edge_coverage": result.get("new_edge_coverage"),
        "attempt_edges": [
            {
                "operator": attempt.get("operator"),
                "generation": attempt.get("generation"),
                "status": attempt.get("status"),
                "pcs": attempt.get("pcs"),
                "new_pcs": attempt.get("new_pcs"),
                "edges": attempt.get("edges"),
                "new_edges": attempt.get("new_edges"),
            }
            for attempt in attempts[:8]
        ],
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

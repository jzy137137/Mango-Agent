import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import dynamic_coverage_feedback


BASE = Path("/home/vboxuser/firmagent-real-round27")
TARGET = sys.argv[1] if len(sys.argv) > 1 else "sub_411B48"
FOLDER = BASE / "reports" / TARGET
SUMMARY = Path("/tmp/firmagent-real-summary.json")

summary = {
    "schema": "mango-firmagent-real-corpus/1",
    "folder": str(FOLDER),
    "target_function": TARGET,
    "firmware": "D-Link DIR-615 C2 3.03RUB21beta06",
    "arch": "mips",
    "dfilter": "0x400000..0x46b0e3",
    "max_length": 16384,
    "max_rounds": 8,
    "firmagent_candidates": 24,
    "firmagent_generations": 3,
    "firmagent_max_corpus": 8,
    "note": ("Real qemu coverage/corpus run on a copy of the DIR-615 report "
             "folder and rootfs; not a vulnerability or precision claim."),
}
started = time.monotonic()
try:
    document = dynamic_coverage_feedback.run_for_folder(
        FOLDER, only=TARGET, max_length=16384, max_rounds=8,
        dfilter="0x400000..0x46b0e3", include_known_positive=False,
        sink_categories=("bof",), prioritize=True,
        firmagent_candidates=24, firmagent_generations=3,
        firmagent_max_corpus=8, write=True, log=print)
    chains = document.get("chains") or []
    fuzz = []
    for chain in chains:
        item = chain.get("firmagent") or {}
        fuzz.append({
            "chain_index": chain.get("chain_index"),
            "positive": bool(chain.get("positive")),
            "base_length": chain.get("base_length"),
            "steps": len(chain.get("steps") or []),
            "schema_mutations": len(chain.get("schema_mutations") or []),
            "field_mutations": len(chain.get("field_mutations") or []),
            "firmagent": {
                "present": bool(item),
                "positive": bool(item.get("positive")),
                "generations_configured": item.get("max_generations"),
                "candidates_configured": item.get("max_candidates"),
                "attempts": len(item.get("attempts") or []),
                "generations_attempted": sorted({
                    int(attempt.get("generation") or 0)
                    for attempt in item.get("attempts") or []
                    if str(attempt.get("generation","")).isdigit()
                }),
                "corpus_size": len(item.get("corpus") or []),
                "coverage_total": item.get("coverage_total"),
                "new_coverage": item.get("new_coverage"),
                "error": item.get("error"),
            },
        })
    summary.update({
        "status": "ok",
        "function": document.get("function"),
        "dfilter_used": document.get("dfilter"),
        "positive_chains": document.get("positive_chains"),
        "chains": fuzz,
        "coverage_feedback_path": str(FOLDER / "coverage-feedback.json"),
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

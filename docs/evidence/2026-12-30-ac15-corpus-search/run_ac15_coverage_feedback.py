import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import dynamic_coverage_feedback


FOLDER = Path("/home/vboxuser/firmagent-ac15-search/reports/C0179-a0")
SUMMARY = Path("/tmp/ac15-coverage-revalidation-summary.json")
started = time.monotonic()
summary = {
    "schema": "mango-ac15-coverage-feedback-revalidation/1",
    "folder": str(FOLDER),
    "function": "formSetCfm",
    "dfilter": "0x8000..0xefce0",
    "note": ("final-code real qemu coverage feedback revalidation on the "
             "AC15 C0179 report; includes field_guard/schema/length stages"),
}
try:
    document = dynamic_coverage_feedback.run_for_folder(
        FOLDER, only="formSetCfm", max_length=16384, max_rounds=8,
        dfilter="0x8000..0xefce0", include_known_positive=True,
        sink_categories=("bof",), prioritize=True,
        firmagent_candidates=0, write=True, log=print)
    chains = []
    for chain in document.get("chains") or []:
        chains.append({
            "chain_index": chain.get("chain_index"),
            "positive": bool(chain.get("positive")),
            "steps": [
                {
                    "length": step.get("length"),
                    "pcs": step.get("pcs"),
                    "new_pcs": step.get("new_pcs"),
                    "status": step.get("status"),
                }
                for step in chain.get("steps") or []
            ],
            "schema_mutations": len(chain.get("schema_mutations") or []),
            "field_mutations": len(chain.get("field_mutations") or []),
            "error": chain.get("error"),
        })
    summary.update({
        "status": "ok",
        "positive_chains": document.get("positive_chains"),
        "chains": chains,
        "elapsed_s": round(time.monotonic() - started, 1),
        "coverage_feedback_path": str(FOLDER / "coverage-feedback.json"),
    })
except Exception as exc:  # noqa: BLE001
    summary["status"] = "error"
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["elapsed_s"] = round(time.monotonic() - started, 1)
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    SUMMARY.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

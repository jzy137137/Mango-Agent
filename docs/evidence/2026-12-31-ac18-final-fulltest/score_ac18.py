import json
import sys
from collections import Counter
from pathlib import Path


def main(result_path, output_path=None):
    result = json.loads(Path(result_path).read_text(encoding="utf-8-sig"))
    old_audit = json.loads(Path(
        "docs/evidence/2026-12-29-ac18-truestrict-v1/dynamic-audit.json"
    ).read_text(encoding="utf-8-sig"))
    old_truth = json.loads(Path(
        "docs/evidence/2026-12-29-ac18-truestrict-v1/truth.json"
    ).read_text(encoding="utf-8-sig"))
    prior = json.loads(Path(
        "docs/evidence/2026-12-29-ac18-truestrict-v1/result.json"
    ).read_text(encoding="utf-8-sig"))

    truth_functions = {
        str(r.get("function") or "").lower()
        for r in old_audit.get("records") or []
        if r.get("in_truth")
    }
    untested = {
        str(x).lower() for x in old_truth.get("truth_untested") or []
    }
    truth_functions |= untested
    new_positive = {
        str(x).lower() for x in result.get("positive_functions") or []
    }
    tested = {
        str(r.get("function") or "").lower()
        for r in result.get("records") or []
    }
    tested_truth = truth_functions & tested
    tp = tested_truth & new_positive
    missing = sorted(tested_truth - new_positive)
    unlabeled = sorted(new_positive - truth_functions)
    prior_positive = {
        str(x).lower() for x in prior.get("positive_functions") or []
    }
    verdicts = Counter()
    for record in result.get("records") or []:
        for key, value in (record.get("dynamic_verdicts") or {}).items():
            verdicts[key] += int(value or 0)
    score = {
        "schema": "mango-ac18-final-score/1",
        "result": str(result_path),
        "stage": result.get("stage"),
        "status": result.get("status"),
        "record_count": result.get("record_count"),
        "positive_count": result.get("positive_count"),
        "positive_functions": result.get("positive_functions"),
        "verdict_totals": dict(verdicts),
        "truth_total": len(truth_functions),
        "truth_tested": len(tested_truth),
        "tp": len(tp),
        "fn": len(missing),
        "missing": missing,
        "truth_untested": sorted(truth_functions - tested),
        "unlabeled_predictions": unlabeled,
        "recall_on_tested_truth": round(
            len(tp) / len(tested_truth), 4) if tested_truth else None,
        "precision": None,
        "precision_reason": "no negative truth supplied",
        "prior_positive_count": prior.get("positive_count"),
        "positive_added_vs_prior": sorted(new_positive - prior_positive),
        "positive_lost_vs_prior": sorted(prior_positive - new_positive),
    }
    text = json.dumps(score, ensure_ascii=False, indent=2)
    if output_path:
        Path(output_path).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))

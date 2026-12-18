"""Small fixed-case evaluator: compare kept candidates with labels."""
from __future__ import annotations

from collections import Counter


def _key(value):
    try:
        return f"0x{int(str(value), 16):x}"
    except (TypeError, ValueError):
        return ""


def evaluate(cases, labels):
    """cases: [{address, sink, source_api, status}], labels: fwmap flow chains."""
    index = {}
    for case in cases:
        key = (_key(case.get("address")), case.get("sink"),
               str(case.get("source_api") or "").lower())
        status = case.get("status")
        index.setdefault(key, []).append(status)
    counts = Counter()
    errors = {"false_positive": [], "false_negative": []}
    for label in labels:
        key = (_key(label.get("address")), label.get("sink"),
               str(label.get("source_api") or "").lower())
        statuses = index.get(key, [])
        positive = any(status in {"weak", "supported"} for status in statuses)
        keep = label.get("verdict") == "keep"
        if keep and positive:
            counts["TP"] += 1
        elif keep:
            counts["FN"] += 1
            errors["false_negative"].append((label.get("function"), label.get("sink")))
        elif positive:
            counts["FP"] += 1
            errors["false_positive"].append((label.get("function"), label.get("sink")))
        else:
            counts["TN"] += 1
    precision = counts["TP"] / (counts["TP"] + counts["FP"]) if counts["TP"] + counts["FP"] else None
    recall = counts["TP"] / (counts["TP"] + counts["FN"]) if counts["TP"] + counts["FN"] else None
    return {"counts": dict(counts),
            "precision": round(precision, 4) if precision is not None else None,
            "recall": round(recall, 4) if recall is not None else None,
            "errors": errors}

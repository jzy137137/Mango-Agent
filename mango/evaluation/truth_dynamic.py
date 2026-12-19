"""Evaluate dynamic verdicts against the AC15 CVE-function truth set.

This is deliberately separate from :mod:`mango.evaluation.truth_ac15`, which
scores static ``keep`` decisions.  Dynamic evaluation answers a narrower
question: on functions in the CVE truth set, did the dynamic runner get at
least one positive chain verdict (or a confirmed command execution)?

The truth file only supplies *positive function labels*.  It has no negative
function set and no per-chain labels, so this module reports observed detection
coverage on tested truth functions and refuses to invent precision/accuracy.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

try:                                                    # package import
    from .truth_ac15 import load_truth
except ImportError:                                     # direct script execution
    from truth_ac15 import load_truth

SCHEMA = "mango-dynamic-truth-eval/1"
POSITIVE_VERDICTS = ("dynamic_crash", "dynamic_confirmed")


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def load_records(roots) -> list[dict]:
    """Load one normalized record per function from dynamic.json files.

    Duplicate function names are rejected instead of silently double-counting.
    Use :func:`merge_records` with an explicit overlay for a second pass.
    """
    records = []
    seen: dict[str, Path] = {}
    for root in roots:
        root = Path(root)
        files = [root] if root.is_file() else sorted(root.rglob("dynamic.json"))
        for path in files:
            data = _read_json(path)
            if not data or not data.get("results"):
                continue
            by_function: dict[str, list[dict]] = {}
            for result in data.get("results") or []:
                if not isinstance(result, dict):
                    continue
                name = str(result.get("function") or "").strip()
                if name:
                    by_function.setdefault(name.lower(), []).append(result)
            for name, results in by_function.items():
                if name in seen:
                    raise ValueError(
                        f"duplicate dynamic results for {name}: {seen[name]} and {path}; "
                        "pass one dataset or use --overlay explicitly")
                seen[name] = path
                records.append({"function": results[0].get("function") or name,
                                "results": results, "source": str(path)})
    return records


def merge_records(base: list[dict], overlay: list[dict]) -> list[dict]:
    """Merge second-pass results into a baseline, per chain index.

    A missing overlay chain means "keep the baseline result".  A chain present
    in both is replaced with the overlay result, not OR-ed into a positive.
    This mirrors how the static payload expansion reran only no-crash chains.
    """
    merged = json.loads(json.dumps(base))
    by_name = {str(rec.get("function") or "").lower(): rec for rec in merged}
    for extra in overlay:
        name = str(extra.get("function") or "").lower()
        target = by_name.get(name)
        if target is None:
            target = {"function": extra.get("function"), "results": []}
            merged.append(target)
            by_name[name] = target
        rows = {row.get("chain_index"): row for row in target.get("results") or []}
        for row in extra.get("results") or []:
            rows[row.get("chain_index")] = row
        target["results"] = sorted(rows.values(),
                                   key=lambda row: (row.get("chain_index") is None,
                                                    row.get("chain_index") or 0))
    return merged


def evaluate(records: list[dict], truth: dict) -> dict:
    """Return observed dynamic-truth counts and explicitly limited metrics."""
    truth_names = {str(name).lower() for name in (truth.get("functions") or {})}
    verdicts: dict[str, int] = {}
    checked_truth = 0
    checked_other = 0
    truth_positive: list[str] = []
    truth_confirmed: list[str] = []
    truth_crash: list[str] = []
    other_positive: list[str] = []
    all_positive: list[str] = []
    chains_total = 0
    for record in records:
        name = str(record.get("function") or "").lower()
        results = record.get("results") or []
        v = [str(row.get("verdict") or "unknown") for row in results]
        for verdict in v:
            verdicts[verdict] = verdicts.get(verdict, 0) + 1
        chains_total += len(results)
        positive = any(verdict in POSITIVE_VERDICTS for verdict in v)
        if name in truth_names:
            checked_truth += 1
            if positive:
                truth_positive.append(name)
            if "dynamic_confirmed" in v:
                truth_confirmed.append(name)
            if "dynamic_crash" in v:
                truth_crash.append(name)
        else:
            checked_other += 1
            if positive:
                other_positive.append(name)
        if positive:
            all_positive.append(name)

    tested = sorted(str(rec.get("function") or "").lower() for rec in records)
    truth_tested = sorted(set(tested) & truth_names)
    truth_untested = sorted(truth_names - set(tested))
    truth_total = len(truth_names)
    truth_positive_count = len(truth_positive)
    metrics = {
        "recall_observed_on_tested_truth": (
            round(truth_positive_count / len(truth_tested), 4) if truth_tested else None),
        "observed_hit_fraction_of_all_truth": (
            round(truth_positive_count / truth_total, 4) if truth_total else None),
        "precision": None,
        "accuracy": None,
        "recall_scope": "only tested truth functions; untested truth functions are not counted",
        "precision_note": "truth-ac15 has no negative labels and no chain-level ground truth",
        "accuracy_note": "no true-negative labels; no defined negatives in this evaluation",
    }
    return {
        "schema": SCHEMA,
        "truth_total": truth_total,
        "truth_tested": len(truth_tested),
        "truth_untested": truth_untested,
        "tested_functions": len(records),
        "tested_non_truth": checked_other,
        "chains_total": chains_total,
        "verdicts": verdicts,
        "truth_positive": truth_positive_count,
        "truth_confirmed": len(truth_confirmed),
        "truth_crash": len(truth_crash),
        "truth_positive_functions": sorted(truth_positive),
        "truth_confirmed_functions": sorted(truth_confirmed),
        "truth_crash_functions": sorted(truth_crash),
        "dynamic_positive_functions": sorted(all_positive),
        "positive_functions_outside_truth": sorted(other_positive),
        "metrics": metrics,
        "notes": [
            "Positive means any chain verdict is dynamic_crash or dynamic_confirmed.",
            "truth-ac15.json labels functions named by an AC15 CVE description, not per-chain truth.",
            "The current tested set was selected upstream and is not a blind random sample.",
            "dynamic_no_crash is 'not reproduced under this payload budget', not a negative label.",
        ],
    }


def render(summary: dict) -> str:
    m = summary["metrics"]
    lines = [
        "# Dynamic truth evaluation",
        "",
        f"- truth functions: {summary['truth_total']}",
        f"- truth functions with dynamic results: {summary['truth_tested']}",
        f"- untested truth functions: {', '.join(summary['truth_untested']) or '—'}",
        f"- tested functions: {summary['tested_functions']}",
        f"- dynamic positive truth functions: {summary['truth_positive']}",
        f"- dynamic confirmed truth functions: {summary['truth_confirmed']}",
        f"- dynamic crash truth functions: {summary['truth_crash']}",
        f"- verdicts: {json.dumps(summary['verdicts'], ensure_ascii=False)}",
        f"- recall on tested truth: {m['recall_observed_on_tested_truth']}",
        f"- observed hit fraction of all truth: {m['observed_hit_fraction_of_all_truth']}",
        f"- precision: {m['precision']} ({m['precision_note']})",
        f"- accuracy: {m['accuracy']} ({m['accuracy_note']})",
        "",
        "Positive truth functions: " + ", ".join(summary["truth_positive_functions"]),
        "",
        "This is not a blind precision/recall benchmark: the tested set contains",
        "truth positive functions selected upstream and no negative controls.",
    ]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dynamic_roots", nargs="+", help="directories containing dynamic.json")
    parser.add_argument("--overlay", action="append", default=[],
                        help="second-pass dynamic results merged by chain index")
    parser.add_argument("--truth", default=None, help="truth JSON (default: data/truth-ac15.json)")
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--md-out", default=None)
    args = parser.parse_args(argv)
    records = load_records(args.dynamic_roots)
    if args.overlay:
        records = merge_records(records, load_records(args.overlay))
    summary = evaluate(records, load_truth(args.truth))
    text = json.dumps(summary, ensure_ascii=False, indent=2)
    print(text)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(render(summary), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Summarize a machine-readable dynamic trigger evidence ledger.

The ledger separates three facts that are easy to conflate in reports:

* handler reachability (a request entered the function),
* trigger evidence (a crash/command effect was actually observed),
* native execution (no harness patch or manual runtime state was needed).

Use ``python -m mango.dynamic.trigger_matrix data/<ledger>.json`` for a
one-line JSON summary.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

BOOL_FIELDS = ("handler_reached", "triggered", "native", "harness_assisted")


def validate_ledger(ledger):
    """Return issues for a trigger ledger; never infer missing facts."""
    issues = []
    if not isinstance(ledger, dict):
        return ["ledger must be an object"]
    entries = ledger.get("entries")
    if not isinstance(entries, list) or not entries:
        return ["entries must be a non-empty list"]
    seen = set()
    for index, entry in enumerate(entries):
        where = f"entries[{index}]"
        if not isinstance(entry, dict):
            issues.append(f"{where} is not an object")
            continue
        cve = str(entry.get("cve") or "")
        if not cve:
            issues.append(f"{where}.cve is required")
        elif cve in seen:
            issues.append(f"{where}.cve duplicates {cve}")
        seen.add(cve)
        for key in BOOL_FIELDS:
            if key in entry and not isinstance(entry[key], bool):
                issues.append(f"{where}.{key} must be boolean")
        if entry.get("triggered") and not entry.get("handler_reached"):
            issues.append(f"{where} cannot be triggered without handler_reached")
        if entry.get("harness_assisted") and entry.get("native"):
            issues.append(f"{where} cannot be both native and harness_assisted")
    return issues


def summarize(ledger):
    """Return counts and percentages for a validated trigger ledger."""
    entries = list((ledger or {}).get("entries") or [])
    total = len(entries)
    reached = sum(1 for item in entries if item.get("handler_reached"))
    triggered = sum(1 for item in entries if item.get("triggered"))
    native = sum(1 for item in entries if item.get("triggered") and item.get("native")
                 and not item.get("harness_assisted"))
    assisted = sum(1 for item in entries if item.get("triggered")
                   and item.get("harness_assisted"))

    def pct(value):
        return round(100.0 * value / total, 1) if total else 0.0

    return {
        "total": total,
        "handler_reached": reached,
        "handler_reach_rate": pct(reached),
        "triggered": triggered,
        "trigger_rate": pct(triggered),
        "native_triggered": native,
        "native_trigger_rate": pct(native),
        "harness_assisted_triggered": assisted,
    }


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python -m mango.dynamic.trigger_matrix <ledger.json>", file=sys.stderr)
        return 2
    ledger = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    issues = validate_ledger(ledger)
    if issues:
        print(json.dumps({"valid": False, "issues": issues}, ensure_ascii=False, indent=2))
        return 1
    print(json.dumps({"valid": True, **summarize(ledger)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Firmware adaptation health for the rule layer.

A rule set that works on AC15 can silently stop working on a firmware with a
different web framework. This module makes that visible: how many endpoint
strings exist, which entry strategy was used, how sources were classified and
how large the unknown-source share is.
"""
from __future__ import annotations

UNKNOWN_KINDS = {"controllability_unverified", "unknown", "unresolved"}


def summary(chains, *, entry_available=False, route_strings=0,
            entry_strategy=None, entry_confidence=None, entry_filter_skipped=False,
            induced_sinks=0):
    kinds = {}
    for chain in chains or []:
        kind = str((chain.get("source") or {}).get("kind") or "unknown")
        kinds[kind] = kinds.get(kind, 0) + 1
    total = sum(kinds.values())
    unknown = sum(count for kind, count in kinds.items() if kind in UNKNOWN_KINDS)
    return {
        "entry_available": bool(entry_available),
        "route_strings": int(route_strings or 0),
        "entry_strategy": entry_strategy,
        "entry_confidence": entry_confidence,
        "entry_filter_skipped": bool(entry_filter_skipped),
        "induced_sinks": int(induced_sinks or 0),
        "source_kinds": kinds,
        "unknown_ratio": round(unknown / total, 3) if total else 0.0,
        "adaptation_note": _note(entry_available, kinds, total, unknown),
    }


def _note(entry_available, kinds, total, unknown):
    notes = []
    if not entry_available:
        notes.append("未找到足够的端点字符串：入口过滤已跳过")
    if total == 0:
        notes.append("本次没有提取出链")
    elif unknown / total > 0.7:
        notes.append("未知来源占比超过 70%：来源规则不适用于该固件，相关链进复核层")
    elif unknown:
        notes.append(f"{unknown}/{total} 条链来源未知，已按复核层保留")
    return "；".join(notes)

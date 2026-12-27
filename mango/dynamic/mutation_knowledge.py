"""Failure-signature -> mutation strategy knowledge for dynamic coverage feedback.

A small adapter over :class:`RepairKnowledge`: each signature stores attempt /
success counts for the coverage strategies (field_guard / schema / length).
The ranked order is advisory metadata that can prioritise the next mutation.
"""
from __future__ import annotations

import json

DEFAULT_STRATEGIES = ("field_guard", "schema", "length")


def mutation_signature(result: dict) -> str:
    """Stable signature for a dynamic no-crash chain (no firmware paths)."""
    return json.dumps({
        "verdict": result.get("verdict"),
        "sink_category": result.get("sink_category"),
        "sink": result.get("sink") or "",
        "source_api": result.get("source_api") or "",
    }, sort_keys=True, ensure_ascii=False)


def _key(signature: str, strategy: str) -> str:
    return f"{signature}::{strategy}"


def strategy_order(signature: str, knowledge=None) -> list[str]:
    """Rank strategies by past success rate, then success count, then default."""
    if knowledge is None:
        return list(DEFAULT_STRATEGIES)

    def rank(name: str):
        stats = knowledge.lookup(_key(signature, name)) or {}
        attempts = int(stats.get("attempts") or 0)
        successes = int(stats.get("successes") or 0)
        rate = successes / attempts if attempts else 0.0
        return (-rate, -successes, DEFAULT_STRATEGIES.index(name))

    return sorted(DEFAULT_STRATEGIES, key=rank)


def attempted_strategies(chain: dict) -> list[str]:
    out = []
    if chain.get("field_mutations"):
        out.append("field_guard")
    if chain.get("schema_mutations"):
        out.append("schema")
    if len(chain.get("steps") or []) > 1:
        out.append("length")
    return out


def winning_strategy(chain: dict) -> str | None:
    if not chain.get("positive"):
        return None
    for name, key in (("field_guard", "field_mutations"),
                      ("schema", "schema_mutations")):
        if any(str(m.get("status")) == "crash" for m in (chain.get(key) or [])):
            return name
    if any(str(s.get("status")) == "crash"
           for s in (chain.get("steps") or [])[1:]):
        return "length"
    return None


def record_feedback(knowledge, document: dict) -> dict:
    """Record attempted strategies and a winning strategy for each chain."""
    touched = 0
    for chain in document.get("chains") or []:
        signature = chain.get("failure_signature")
        if not signature:
            continue
        for name in attempted_strategies(chain):
            knowledge.record_attempt(_key(signature, name), name)
            touched += 1
        winner = winning_strategy(chain)
        if winner:
            knowledge.record_success(_key(signature, winner), winner)
    return {"strategies_touched": touched,
            "positive_chains": sum(1 for c in document.get("chains") or []
                                   if c.get("positive"))}

"""FirmAgent-inspired sink-directed path priority (first slice).

The current flow report exposes statement propagation metadata but not CFG
edges, so this is a deterministic *proxy* for sink distance: source->sink
statement index gap, guard-condition count and propagation hops.  It is a
ranking signal only; it never changes a verdict.
"""
from __future__ import annotations

SCHEMA = "mango-path-priority/1"
LIMITATIONS = [
    "proxy from report propagation metadata; not a full CFG shortest path",
    "a high score does not prove the chain reaches the sink",
]


def _index(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def score_chain(chain: dict, report: dict | None = None) -> dict:
    chain = chain or {}
    source = chain.get("source") or {}
    sink = chain.get("sink") or {}
    src_i = _index(source.get("index"))
    sink_i = _index(sink.get("index"))
    distance = None
    if src_i is not None and sink_i is not None and sink_i >= src_i:
        distance = sink_i - src_i
    hops = len(chain.get("propagation") or [])
    if distance is None:
        # No ordering/distance metadata: use the propagation length as a
        # bounded fallback rather than claiming an exact CFG distance.
        distance = max(1, hops)
    guard = str(chain.get("guard") or "")
    guard_conditions = guard.count("&&") + guard.count("||")
    score = round(1.0 / (1.0 + int(distance) + guard_conditions), 4)
    return {
        "schema": SCHEMA,
        "score": score,
        "distance_proxy": int(distance),
        "guard_conditions": guard_conditions,
        "propagation_hops": hops,
        "source_index": src_i,
        "sink_index": sink_i,
        "method": "propagation-distance-proxy",
        "limitations": LIMITATIONS,
    }


def chain_priorities(report: dict | None) -> list[dict]:
    """Return per-flow-chain priorities in original chain-index order."""
    chains = (report or {}).get("flow", {}).get("chains") or []
    out = []
    for i, chain in enumerate(chains):
        item = score_chain(chain, report)
        item["chain_index"] = i
        out.append(item)
    return out


def rank_chain_indices(report: dict | None) -> list[int]:
    """High-priority (closest/least-guarded) chain indices first."""
    items = chain_priorities(report)
    return [x["chain_index"] for x in sorted(
        items, key=lambda x: (-x["score"], x["chain_index"]))]

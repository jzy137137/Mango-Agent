"""Canonical chain contract shared by extraction, rules, and keep aggregation."""
from __future__ import annotations

SCHEMA = "ida-chain/1"

REQUIRED_SINK_FIELDS = ("api", "arguments", "argument_index", "via", "sink_category")
REQUIRED_SOURCE_FIELDS = ("api", "kind")


def _args(chain):
    sink = chain.get("sink") or {}
    args = sink.get("arguments")
    if args is None:
        args = sink.get("sink_args")
    return list(args) if isinstance(args, (list, tuple)) else []


def normalize(chain):
    """Fill derived fields without inventing evidence."""
    sink = dict(chain.get("sink") or {})
    source = dict(chain.get("source") or {})
    args = _args(chain)
    via = sink.get("via")
    if not via and isinstance(sink.get("argument_index"), int) and 0 <= sink["argument_index"] < len(args):
        via = args[sink["argument_index"]]
    guard = str(chain.get("guard") or "")
    sink.update({
        "arguments": args,
        "sink_args": args,
        "via": via,
        "sink_category": sink.get("sink_category") or "unknown",
        "guard_lines": [line for line in guard.split("\x00") if line],
    })
    source.setdefault("api", "")
    source.setdefault("kind", "unknown")
    missing = []
    for field in REQUIRED_SINK_FIELDS:
        if sink.get(field) in (None, ""):
            missing.append("sink." + field)
    for field in REQUIRED_SOURCE_FIELDS:
        if source.get(field) in (None, ""):
            missing.append("source." + field)
    write = chain.get("memory_write") or {}
    if sink.get("sink_category") in {"bof"} and not write:
        missing.append("memory_write")
    out = dict(chain)
    out.update({"schema": SCHEMA, "source": source, "sink": sink,
                "missing_schema_fields": missing})
    return out


def validate(chain):
    return not chain.get("missing_schema_fields")

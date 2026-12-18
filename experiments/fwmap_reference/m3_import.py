"""Import fwmap M3 chain evidence without importing its verdict labels."""
from __future__ import annotations

import json
from pathlib import Path

from mango.analysis.flow_analysis import split_args


def _source_kind(api):
    low = str(api or "").lower()
    if low in {"getvalue", "nvram_get", "nvram_safe_get", "apmib_get"}:
        return "configuration_unverified"
    if low.startswith(("sub_", "fun_")):
        return "external_input_candidate"
    return "external_direct"


def to_chain(row):
    args = split_args(row.get("sink_args") or "")
    return {
        "schema": "ida-chain/1",
        "source": {"api": row.get("source_api") or "", "param": row.get("source_param") or "",
                   "kind": _source_kind(row.get("source_api"))},
        "sink": {"api": row.get("sink") or "", "arguments": args,
                 "via": row.get("via") or "", "sink_category": row.get("sink_category") or "",
                 "guard_lines": str(row.get("guard") or "").split("\x00")},
        "guard": row.get("guard") or "",
        "memory_write": {"bounded": bool(row.get("bounded_copy"))},
        "m3": {"weak": row.get("weak"), "induced_sink": row.get("induced_sink"),
               "induced_source": row.get("induced_source"), "hops": row.get("hops")},
    }


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    grouped = {}
    for row in data.get("chains", []):
        address = str(row.get("address") or "").lower()
        try:
            address = f"0x{int(address, 16):x}"
        except ValueError:
            continue
        grouped.setdefault(address, []).append(to_chain(row))
    return grouped

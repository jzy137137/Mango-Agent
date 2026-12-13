"""Local M3 taint engine wrapper: catalog + device API profile -> chains."""
from __future__ import annotations

import json
import re
from pathlib import Path

import m3_engine


def load_context(profile_path=None):
    sources, sinks, weak = m3_engine._load_catalog(m3_engine.catalog_path())
    wrappers = set()
    if profile_path and Path(profile_path).is_file():
        data = json.loads(Path(profile_path).read_text(encoding="utf-8-sig"))
        sources.update(data.get("return_sources") or [])
        inferred = data.get("inferred_sources") or []
        for item in inferred:
            if isinstance(item, dict) and item.get("function"):
                sources.add(item["function"])
        for name in data.get("weak_sources") or []:
            if isinstance(name, str):
                weak[name] = "weak"
        sinks.update(data.get("sinks") or {})
        for hint in data.get("sink_wrapper_hints") or []:
            wrapper, target = hint.get("function"), hint.get("via")
            if wrapper and target in sinks:
                sinks[wrapper] = sinks[target]
                wrappers.add(wrapper)
    return sources, sinks, weak, wrappers


def analyze(function, address, code, profile_path=None):
    sources, sinks, weak, wrappers = load_context(profile_path)
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    rows = m3_engine.analyze_c(function, address, code, sources, sinks, weak)
    for row in rows:
        if row.get("sink") in wrappers:
            row["induced_sink"] = True
    return rows

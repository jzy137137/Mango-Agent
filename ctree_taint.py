"""Own ctree-assisted taint chains (no fwmap code).

Uses IDA's structured lvars/def-use events plus pseudocode text for assignment
right-hand sides. This is a first integration layer, not a full dataflow engine.
"""
from __future__ import annotations

import re

from flow_analysis import RETURN_SOURCES, SINKS

ASSIGN = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+)$")
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
CONTROL = re.compile(r"[\x00-\x1f]")


def clean_name(value):
    text = CONTROL.sub(" ", str(value or ""))
    names = re.findall(r"[A-Za-z_]\w{2,}", text)
    return names[-1] if names else ""


def _source_in(rhs):
    for api in RETURN_SOURCES:
        if re.search(rf"\b{re.escape(api)}\s*\(", rhs):
            return api
    match = re.search(r"\b((?:sub|FUN)_[0-9A-Fa-f]+)\s*\(", rhs)
    return match.group(1) if match else ""


def analyze(ida, address):
    info = ida.execute("decompiler_info", {"address": address})
    events = ida.execute("def_use", {"address": address})
    lines = info.get("lines") or []
    lvars = {item.get("name"): item for item in info.get("lvars") or []}
    assignments = {}
    for index, line in enumerate(lines):
        text = line.get("text", "")
        match = ASSIGN.match(text)
        if match:
            assignments.setdefault(match.group(1), (index, match.group(2)))
    for event in events.get("events") or []:
        if event.get("event") == "assign" and event.get("lvar") and event.get("rhs"):
            assignments[event["lvar"]] = (None, event["rhs"])
    out = []
    for event in events.get("events") or []:
        if event.get("event") != "call":
            continue
        sink = clean_name(event.get("callee"))
        if sink not in SINKS:
            continue
        call_index = event.get("address")
        for argument_index, arg in enumerate(event.get("args") or []):
            via = arg.get("lvar")
            expression = arg.get("text") or ""
            if not via:
                via = next((name for name in lvars if re.search(
                    rf"\b{re.escape(name)}\b", expression)), "")
            if not via:
                continue
            definition = assignments.get(via)
            if not definition:
                continue
            line_index, rhs = definition
            source = _source_in(rhs)
            if not source:
                continue
            guard = []
            if isinstance(line_index, int):
                for line in lines[line_index + 1:]:
                    text = line.get("text", "")
                    if re.search(r"\b(?:if|switch|while|for)\b", text) and via in text:
                        guard.append(text.strip())
            category = "ci" if sink in {"doSystemCmd", "system", "popen"} else "bof"
            out.append({
                "source": {"api": source,
                           "kind": "external_wrapper_unresolved" if source.lower().startswith(("sub_", "fun_"))
                           else "external_direct",
                           "index": line_index,
                           "code": rhs},
                "sink": {"api": sink,
                         "arguments": [item.get("text", "") for item in (event.get("args") or [])],
                         "argument_index": argument_index, "via": via,
                         "sink_category": category, "code": ""},
                "guard": "\x00".join(guard),
                "memory_write": {},
                "chain_engine": "own_ctree",
                "ctree_call_address": call_index,
            })
    return out

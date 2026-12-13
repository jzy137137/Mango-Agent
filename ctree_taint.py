"""Own ctree-assisted taint chains (no fwmap code).

Builds a recursive assignment graph from IDA ctree events and pseudocode text.
Still intentionally conservative: unresolved variables produce no chain.
"""
from __future__ import annotations

import re

from flow_analysis import RETURN_SOURCES, SINKS

ASSIGN = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.+)$")
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
CONTROL = re.compile(r"[\x00-\x1f]")
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
CONST_LEN = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)$")
KEYWORDS = {"if", "else", "for", "while", "do", "switch", "return", "goto",
            "sizeof", "int", "char", "void", "unsigned", "signed", "short",
            "long", "const", "struct", "BYTE", "DWORD", "WORD"}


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


def _variables(text):
    return {name for name in IDENT.findall(str(text or "")) if name not in KEYWORDS}


def _category(sink):
    return "ci" if sink in {"doSystemCmd", "system", "popen"} else "bof"


def _wrapper_target(ida, name, cache=None, depth=3):
    """Resolve a wrapper call to the dangerous API it reaches (one level)."""
    cache = cache if cache is not None else {}
    if name in cache:
        return cache[name]
    cache[name] = None
    if depth <= 0:
        return None
    try:
        function = ida.execute("function_by_name", {"name": name})
        events = ida.execute("def_use", {"address": function["address"]})
    except Exception:
        return None
    for event in events.get("events") or []:
        if event.get("event") != "call":
            continue
        callee = clean_name(event.get("callee"))
        if callee in SINKS:
            cache[name] = callee
            return callee
        nested = _wrapper_target(ida, callee, cache, depth - 1)
        if nested:
            cache[name] = nested
            return nested
    return None


def analyze(ida, address, wrapper_cache=None):
    wrapper_cache = wrapper_cache if wrapper_cache is not None else {}
    info = ida.execute("decompiler_info", {"address": address})
    events = ida.execute("def_use", {"address": address})
    lines = info.get("lines") or []
    lvars = {item.get("name"): item for item in info.get("lvars") or []}

    assignments = {}
    for event in events.get("events") or []:
        if event.get("event") == "assign" and event.get("lvar") and event.get("rhs"):
            assignments.setdefault(event["lvar"], []).append(
                {"rhs": event["rhs"], "line": None, "address": event.get("address")})
    for index, line in enumerate(lines):
        text = line.get("text", "")
        match = ASSIGN.match(text)
        if match:
            assignments.setdefault(match.group(1), []).append(
                {"rhs": match.group(2), "line": index, "address": line.get("address")})

    def resolve(name, stack=()):
        if name in stack or name not in assignments:
            return None
        for definition in assignments[name]:
            rhs = definition["rhs"]
            source = _source_in(rhs)
            if source:
                return {"api": source, "rhs": rhs, "line": definition["line"],
                        "via": name,
                        "kind": "external_wrapper_unresolved"
                        if source.lower().startswith(("sub_", "fun_")) else "external_direct",
                        "propagation": list(stack) + [name]}
            for dep in _variables(rhs):
                result = resolve(dep, tuple(stack) + (name,))
                if result:
                    return result
        return None

    out = []
    for event in events.get("events") or []:
        if event.get("event") != "call":
            continue
        sink = clean_name(event.get("callee"))
        actual = sink
        if sink not in SINKS:
            actual = _wrapper_target(ida, sink, wrapper_cache)
            if not actual:
                continue
        args = event.get("args") or []
        sink_line = next((index for index, line in enumerate(lines)
                          if sink in line.get("text", "")), None)
        for argument_index, arg in enumerate(args):
            text = arg.get("text") or ""
            names = []
            if arg.get("lvar"):
                names.append(arg["lvar"])
            names.extend(name for name in _variables(text) if name not in names)
            for via in names:
                source = resolve(via)
                if not source:
                    continue
                guard = []
                start = source.get("line")
                if isinstance(start, int) and sink_line is not None:
                    for line in lines[start + 1:sink_line]:
                        body = line.get("text", "")
                        if re.search(r"\b(?:if|switch|while|for)\b", body) and via in body:
                            guard.append(body.strip())
                memory_write = {}
                if actual in {"memcpy", "strncpy", "strncat", "memmove"} and len(args) >= 3:
                    length = (args[2].get("text") or "").strip()
                    memory_write = {"destination": args[0].get("text", ""),
                                    "length": length,
                                    "bounded": bool(CONST_LEN.fullmatch(length))}
                out.append({
                    "source": {"api": source["api"], "kind": source["kind"],
                               "index": source.get("line"), "code": source["rhs"]},
                    "sink": {"api": actual,
                             "arguments": [item.get("text", "") for item in args],
                             "argument_index": argument_index, "via": via,
                             "sink_category": _category(actual), "code": "",
                             "wrapper": sink if actual != sink else ""},
                    "propagation": [{"via": name} for name in source["propagation"]],
                    "guard": "\x00".join(guard),
                    "memory_write": memory_write,
                    "chain_engine": "own_ctree",
                    "ctree_call_address": event.get("address"),
                })
                break
    return out

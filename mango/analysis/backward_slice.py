"""Sink-driven backward slice for IDA pseudocode.

The slicer starts at one sink argument, walks assignments backwards, and stops
at a known source API. It deliberately returns unresolved instead of guessing.
"""
from __future__ import annotations

import re

from mango.core import chain_schema
from mango.analysis.flow_analysis import RETURN_SOURCES, SINKS, split_args, statements

CONST_LENGTH = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)$")

ASSIGN = re.compile(r"(?<![=!<>])\b([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$", re.S)
WRAPPER = re.compile(r"\b((?:sub|FUN)_[0-9A-Fa-f]+)\s*\(")
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "return", "goto", "sizeof",
    "int", "char", "void", "unsigned", "signed", "short", "long", "float", "double",
    "const", "static", "struct", "typedef", "BYTE", "DWORD", "WORD", "bool",
}


def _variables(expression):
    return {name for name in IDENT.findall(expression or "") if name not in KEYWORDS}


def _call_args(code, name):
    match = re.search(rf"\b{re.escape(name)}\s*\(", code)
    if not match:
        return []
    start = match.end() - 1
    depth, quote, escaped = 0, "", False
    for index in range(start, len(code)):
        char = code[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in {'"', "'"}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return split_args(code[start + 1:index])
    return []


def _kind(source_api):
    if source_api in {"websGetVar", "webGetVar", "cgiFormString", "web_get_param",
                      "web_get_para", "get_web_param", "websHeader", "websGetCookie"}:
        return "external_direct"
    if source_api in {"GetValue", "nvram_get", "nvram_safe_get", "acosNvramConfig_get", "apmib_get"}:
        return "config"
    if source_api in {"read", "recv", "recvfrom", "recvmsg", "fgets"}:
        return "socket_or_config"
    return "unknown"


def _category(api):
    if api in {"system", "doSystemCmd", "doSystem", "popen"}:
        return "ci"
    if api in {"printf", "fprintf", "sprintf", "vsprintf"}:
        return "fmt"
    return "bof"


def slice_sink(code, sink_statement, sink_api, argument_index, source_apis=None):
    """Slice one sink argument. Returns a canonical chain or unresolved dict."""
    source_apis = source_apis or {}
    shape, rows = statements(code)
    if sink_statement < 0 or sink_statement >= len(rows):
        return {"status": "unresolved", "missing": ["sink_statement_out_of_range"]}
    row = rows[sink_statement]
    args = _call_args(row["code"], sink_api)
    if argument_index >= len(args):
        return {"status": "unresolved", "missing": ["sink_argument_missing"]}
    target = args[argument_index]
    via = next(iter(_variables(target)), "")
    defs = {}
    for index in range(0, sink_statement):
        match = ASSIGN.search(rows[index]["code"])
        if match:
            defs[match.group(1)] = (index, match.group(2))
    queue = list(_variables(target))
    visited = set()
    source = None
    source_index = None
    while queue:
        name = queue.pop(0)
        if name in visited:
            continue
        visited.add(name)
        definition = defs.get(name)
        if not definition:
            continue
        index, expression = definition
        direct = next((api for api in RETURN_SOURCES if re.search(rf"\b{re.escape(api)}\s*\(", expression)), None)
        if direct:
            source = {"api": direct, "kind": _kind(direct),
                      "statement": index, "code": rows[index]["code"]}
            source_index = index
            break
        helper = next((name for name in source_apis
                       if re.search(rf"\b{re.escape(name)}\s*\(", expression)), None)
        if helper:
            source = {"api": helper, "kind": source_apis[helper],
                      "statement": index, "code": rows[index]["code"]}
            source_index = index
            break
        wrapper = WRAPPER.search(expression)
        if wrapper:
            source = {"api": wrapper.group(1), "kind": "external_wrapper_unresolved",
                      "statement": index, "code": rows[index]["code"]}
            source_index = index
            break
        queue.extend(_variables(expression) - visited)
    if not source or source_index is None:
        return {"status": "unresolved", "missing": ["source_not_found"],
                "sink": {"api": sink_api, "arguments": args, "argument_index": argument_index,
                         "via": via, "statement": sink_statement}}
    guard = []
    for index in range(source_index + 1, sink_statement + 1):
        text = rows[index]["code"]
        if ("if" in text or "strlen" in text) and via and via in text:
            kind = "upper_bound" if re.search(r">\s*(0x[\da-fA-F]+|\d+)", text) else "check"
            guard.append({"statement": index, "text": text, "via": via, "kind": kind})
    memory_write = {}
    if sink_api in {"memcpy", "strncpy", "strncat", "snprintf", "memmove"}:
        length = args[2].strip() if len(args) >= 3 else ""
        memory_write = {
            "destination": args[0].strip() if args else "",
            "length": length,
            "bounded": bool(CONST_LENGTH.fullmatch(length)),
        }
    chain = chain_schema.normalize({
        "source": source,
        "propagation": [{"via": name} for name in sorted(visited)],
        "sink": {"api": sink_api, "arguments": list(args),
                 "argument_index": argument_index, "via": via,
                 "sink_category": _category(sink_api), "statement": sink_statement,
                 "code": row["code"]},
        "guard": "\x00".join(item["text"] for item in guard),
        "memory_write": memory_write,
    })
    chain["status"] = "complete" if chain_schema.validate(chain) else "unresolved"
    chain["missing"] = list(chain.get("missing_schema_fields") or [])
    if source.get("kind") == "external_wrapper_unresolved":
        chain["missing"].append("wrapper_origin_unresolved")
    return chain


def slice_function(code, only_api=None, source_apis=None):
    """Slice every sink occurrence in a function, deduplicated by sink statement."""
    source_apis = source_apis or {}
    shape, rows = statements(code)
    results, seen = [], set()
    for index, row in enumerate(rows):
        for api, indices in SINKS.items():
            if not re.search(rf"\b{re.escape(api)}\s*\(", row["code"]):
                continue
            if only_api and api != only_api:
                continue
            args = _call_args(row["code"], api)
            indices = list(range(len(args))) if indices is None else indices
            for argument_index in indices:
                key = (index, api, argument_index)
                if key in seen:
                    continue
                seen.add(key)
                results.append(slice_sink(code, index, api, argument_index,
                                          source_apis=source_apis))
    return results

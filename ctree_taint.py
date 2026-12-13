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
CONST_LEN = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)[uUlL]{0,3}$")
CI_CALL = re.compile(r"\b(doSystemCmd|system|popen)\s*\(")
BOF_CALL = re.compile(r"\b(strcpy|strcat|sprintf|vsprintf|memcpy|strncpy|"
                      r"sscanf|fprintf|printf|snprintf)\s*\(")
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


def _source_param(rhs):
    match = re.search(r'"([^"\\]{1,64})"', str(rhs or ""))
    return match.group(1) if match else ""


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


def _param_names(code):
    """Parameter names of a decompiled function, in call order (a1, a2, ...)."""
    first = next((line for line in str(code or "").splitlines() if line.strip()), "")
    match = re.search(r"\(([^)]*)\)", first)
    if not match:
        return []
    inner = match.group(1).strip()
    if not inner or inner == "void":
        return []
    parts, depth, current = [], 0, ""
    for char in inner:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    names = []
    for part in parts:
        tokens = re.findall(r"[A-Za-z_]\w*", part)
        names.append(tokens[-1] if tokens else "")
    return names


def _decompile_text(ida, name):
    """Wrapper pseudocode, cached on the IDA handle for the whole run."""
    cache = getattr(ida, "_ctree_decompile_cache", None)
    if cache is None:
        cache = {}
        ida._ctree_decompile_cache = cache
    if name in cache:
        return cache[name]
    text = ""
    try:
        function = ida.execute("function_by_name", {"name": name})
        address = function.get("address") if isinstance(function, dict) else function
        if address:
            body = ida.execute("decompile", {"address": address})
            text = body.get("code", "") if isinstance(body, dict) else str(body or "")
    except Exception:
        text = ""
    cache[name] = text
    return text


def _verify_induced_sink(ida, wrapper, index, category):
    """fwmap's induced-sink check: the wrapper has a sink of this kind, but does
    the tainted argument actually reach it? True / False / None (cannot tell)."""
    code = _decompile_text(ida, wrapper)
    names = _param_names(code)
    if index >= len(names) or not names[index]:
        return None
    calls = CI_CALL if category == "ci" else BOF_CALL
    lines = [line for line in code.splitlines() if calls.search(line)]
    if not lines:
        return None
    parameter = names[index]
    return any(re.search(rf"\b{re.escape(parameter)}\b", line) for line in lines)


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

    def resolve(name, stack=(), before=None):
        if name in stack or name not in assignments:
            return None
        definitions = assignments[name]
        if isinstance(before, int):
            # The definition that reaches the sink is the last one before it;
            # an earlier assignment may have been overwritten (fwmap's
            # "reassigned" check). Fall back to all definitions when the
            # decompiler gave no line numbers.
            earlier = [item for item in definitions
                       if isinstance(item.get("line"), int) and item["line"] < before]
            if earlier:
                definitions = earlier
        for definition in reversed(definitions):
            rhs = definition["rhs"]
            source = _source_in(rhs)
            if source:
                return {"api": source, "rhs": rhs, "line": definition["line"],
                        "via": name,
                        "kind": "external_wrapper_unresolved"
                        if source.lower().startswith(("sub_", "fun_")) else "external_direct",
                        "propagation": list(stack) + [name]}
            for dep in _variables(rhs):
                result = resolve(dep, tuple(stack) + (name,), before)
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
                source = resolve(via, before=sink_line)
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
                # The value that reaches the sink may first be narrowed to an
                # integer (atoi/strtol); then a numeric format cannot carry an
                # arbitrary string. Record it so the chain rules can use it.
                numeric = False
                for step in (source.get("propagation") or [])[:-1]:
                    for definition in assignments.get(step, []):
                        if re.search(r"\b(?:atoi|strtol|strtoul|atol)\s*\(", definition["rhs"]):
                            numeric = True
                            break
                    if numeric:
                        break
                out.append({
                    "source": {"api": source["api"], "kind": source["kind"],
                               "index": source.get("line"), "code": source["rhs"],
                               "source_param": _source_param(source["rhs"]),
                               "weak": source["kind"] == "external_wrapper_unresolved"},
                    "sink": {"api": actual,
                             "arguments": [item.get("text", "") for item in args],
                             "argument_index": argument_index, "via": via,
                             "sink_category": _category(actual), "code": "",
                             "wrapper": sink if actual != sink else "",
                             "induced_sink": actual != sink},
                    "induced_source": source["kind"] == "external_wrapper_unresolved",
                    "numeric_narrowed": numeric,
                    "sink_verified": (_verify_induced_sink(ida, sink, argument_index,
                                                          _category(actual))
                                      if actual != sink else None),
                    "propagation": [{"via": name} for name in source["propagation"]],
                    "guard": "\x00".join(guard),
                    "memory_write": memory_write,
                    "chain_engine": "own_ctree",
                    "ctree_call_address": event.get("address"),
                })
                break
    return out

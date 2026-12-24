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
CAPACITY = re.compile(r"(?:char|BYTE|_BYTE|unsigned char|__int8)\s+(\w+)\s*\[\s*(\d+)\s*\]")
DESTINATION_FIRST = {"strcpy", "strcat", "sprintf", "vsprintf", "strncpy",
                     "snprintf", "memcpy", "memmove", "strlcpy", "strlcat"}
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
    # fwmap-style sink induction: a wrapper that reaches a command primitive
    # through the call graph is a sink too, even when its name is not in SINKS.
    try:
        import sink_catalog
        seed = sink_catalog.classify(ida, name)
    except Exception:
        seed = None
    if seed:
        cache[name] = seed
        return seed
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
    # Ghidra may prepend block comments such as
    # "/* WARNING: Removing unreachable block (ram,0x0047f410) */" before the
    # signature; strip comments first, otherwise the first (...) belongs to the
    # warning text and parameter mapping becomes ['ram','x0047f410'] (seen on
    # AC20 set_qosMib_list), which breaks helper taint seeding.
    text = re.sub(r"/\*.*?\*/", "", str(code or ""), flags=re.S)
    first = next((line for line in text.splitlines() if line.strip()), "")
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
    tainted = _tainted_values(code, names[index])
    for line in lines:
        for call in re.finditer(r"\b([A-Za-z_]\w*)\s*\(([^()]*)\)", line):
            api = call.group(1)
            for position, argument in enumerate(_split(call.group(2))):
                if position == 0 and api in DESTINATION_FIRST:
                    continue
                if any(re.search(rf"\b{re.escape(value)}\b", argument) for value in tainted):
                    return True
    return False


def _split(text):
    """Split a call argument list on top-level commas."""
    parts, depth, current, quote, escaped = [], 0, "", None, False
    for char in str(text or ""):
        if quote:
            current += char
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            current += char
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += char
    if current.strip():
        parts.append(current.strip())
    return parts


def _tainted_values(code, seed):
    """Follow one hop of assignments inside a wrapper (param -> locals)."""
    tainted = {seed}
    rows = []
    for line in str(code or "").splitlines():
        body = line.split("*/")[-1]
        match = re.match(r"\s*([A-Za-z_]\w*)\s*=\s*(.+?);\s*$", body)
        if match:
            rows.append((match.group(1), match.group(2)))
    changed = True
    while changed:
        changed = False
        for lhs, rhs in rows:
            if lhs in tainted:
                continue
            if any(re.search(rf"\b{re.escape(value)}\b", rhs) for value in tainted):
                tainted.add(lhs)
                changed = True
    return tainted


def _capacities(lines):
    """Local array sizes: destination capacity for copy/format sinks."""
    found = {}
    for line in lines:
        text = line.get("text", "")
        match = CAPACITY.search(text)
        if not match:
            continue
        size = int(match.group(2))
        if 1 <= size <= 0x100000:
            found[match.group(1)] = {
                "capacity": size,
                "storage": "stack" if re.search(r"bp-|sp\+", text) else "global"}
    return found


def _destination(text):
    expression = re.sub(r"^\([^)]*\)\s*", "", str(text or "").strip())
    match = re.match(r"([A-Za-z_]\w*)", expression)
    return match.group(1) if match else ""


def int_constant(text):
    """Integer value of a C constant, tolerating u/U/l/L suffixes."""
    value = str(text or "").strip().rstrip("uUlL")
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        return None


def analyze(ida, address, wrapper_cache=None):
    wrapper_cache = wrapper_cache if wrapper_cache is not None else {}
    info = ida.execute("decompiler_info", {"address": address})
    events = ida.execute("def_use", {"address": address})
    lines = info.get("lines") or []
    lvars = {item.get("name"): item for item in info.get("lvars") or []}
    capacities = _capacities(lines)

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
                    # Keep every statement between the source and the sink, not
                    # only if-lines: a length check is often two statements
                    # ("n = strlen(src); if (n < 0x100) ...") and the comparison
                    # line alone does not name the tainted variable.
                    for line in lines[start + 1:sink_line][:40]:
                        body = (line.get("text") or "").strip()
                        if body:
                            guard.append(body)
                memory_write = {}
                # fwmap's kill / bounded-source checks: what happens to the
                # tainted value between the source statement and the sink.
                taint_killed = False
                bounded_source = None
                path = set(source.get("propagation") or [])
                if path and isinstance(source.get("line"), int) and sink_line is not None:
                    source_text = lines[source["line"]].get("text") or ""
                    source_indent = len(source_text) - len(source_text.lstrip())
                    for line in lines[source["line"] + 1:sink_line]:
                        raw = line.get("text") or ""
                        body = raw.strip()
                        if not body:
                            continue
                        # A write inside a deeper block (if/for body) is
                        # conditional: the tainted path may still reach the
                        # sink, so it is not an unconditional kill.
                        if len(raw) - len(raw.lstrip()) > source_indent:
                            continue
                        assignment = re.match(r"([A-Za-z_]\w*)\s*=\s*(.+)$", body)
                        if assignment and assignment.group(1) in path:
                            rhs = assignment.group(2)
                            bare = re.sub(r'"(?:\\.|[^"\\])*"', "", rhs)
                            if not re.search(r"[A-Za-z_]\w*", bare):
                                taint_killed = True
                                break
                        call = re.match(r"([A-Za-z_]\w*)\s*\((.*)\)\s*;?$", body)
                        if not call:
                            continue
                        name, arguments = call.group(1), _split(call.group(2))
                        if not arguments or arguments[0].strip() not in path:
                            continue
                        if name == "memset" and len(arguments) >= 2:
                            bare = re.sub(r'"(?:\\.|[^"\\])*"', "", arguments[1])
                            if not re.search(r"[A-Za-z_]\w*", bare):
                                taint_killed = True
                                break
                        if name in {"strcpy", "strcat", "sprintf", "vsprintf"}:
                            rest = arguments[1:] if len(arguments) > 1 else []
                            if rest and all(not re.search(r"[A-Za-z_]\w*",
                                                          re.sub(r'"(?:\\.|[^"\\])*"', "", arg))
                                            for arg in rest):
                                taint_killed = True
                                break
                        if name in {"strncpy", "memcpy", "snprintf", "vsnprintf"} and len(arguments) >= 3:
                            length = arguments[2].strip() if name != "snprintf" else arguments[1].strip()
                            value = int_constant(length) if CONST_LEN.fullmatch(length) else None
                            if value is not None:
                                bounded_source = value
                destination = _destination(args[0].get("text", "") if args else "")
                if actual in DESTINATION_FIRST and destination:
                    info = capacities.get(destination) or {}
                    memory_write["destination"] = {"name": destination}
                    if info.get("capacity"):
                        memory_write["destination"].update({"capacity_bytes": info["capacity"],
                                                            "capacity_status": "local_array",
                                                            "storage": info.get("storage")})
                    if actual in {"memcpy", "strncpy", "strncat", "memmove"} and len(args) >= 3:
                        length = (args[2].get("text") or "").strip()
                        memory_write["length_expression"] = length
                        memory_write["bounded"] = bool(CONST_LEN.fullmatch(length))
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
                             "argument_index": argument_index, "via": via, "index": sink_line,
                             "sink_category": _category(actual), "code": "",
                             "wrapper": sink if actual != sink else "",
                             "induced_sink": actual != sink},
                    "induced_source": source["kind"] == "external_wrapper_unresolved",
                    "numeric_narrowed": numeric,
                    "taint_killed": taint_killed,
                    "bounded_source": bounded_source,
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

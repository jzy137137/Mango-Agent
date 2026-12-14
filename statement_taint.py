"""Statement-level taint extraction in the style of fwmap's M3 analyzer.

The older ``ctree_taint`` engine resolves each sink argument upwards, so it
cannot see what happens to a value between the source and the sink. This
module walks the decompiled statements in order and keeps a taint
environment, which lets it:

- propagate taint through assignments, including ``atoi`` narrowing;
- track buffer writes (``strcpy``/``strncpy``/``memcpy``/``sprintf``/``memset``)
  so a bounded upstream copy becomes ``bounded_source``;
- kill taint on a constant overwrite at the same block level (a write inside a
  deeper ``if`` body is conditional and does not kill the outer value);
- use the real sink argument text, and for wrapper sinks remap the argument
  through the wrapper's parameters to the inner call position.

The output schema stays the same as ``ctree_taint`` so rules, keep
aggregation and reports do not change.
"""
from __future__ import annotations

import re

from flow_analysis import RETURN_SOURCES, SINKS
import ctree_taint as ct
import source_catalog

ASSIGN = ct.ASSIGN
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
NUMERIC = re.compile(r"\b(?:atoi|strtol|strtoul|atol)\s*\(")
KEYWORDS = {"if", "else", "for", "while", "do", "switch", "return", "goto",
            "sizeof", "int", "char", "void", "unsigned", "signed", "short",
            "long", "const", "struct", "BYTE", "DWORD", "WORD", "true", "false"}
BUFFER_WRITES = {"strcpy", "strncpy", "memcpy", "strcat", "sprintf", "vsprintf",
                 "snprintf", "memset", "sscanf", "memmove", "strncat"}
ASSIGN_ANY = re.compile(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*")


def _idents(text):
    return {name for name in IDENT.findall(str(text or "")) if name not in KEYWORDS}


def _assignments_in(body):
    """Every assignment in a statement, including ones inside if/for heads."""
    for match in ASSIGN_ANY.finditer(body):
        lhs = match.group(1)
        depth, end = 0, match.end()
        while end < len(body):
            char = body[end]
            if char in "([":
                depth += 1
            elif char in ")]":
                if depth == 0:
                    break
                depth -= 1
            elif char in ",;" and depth == 0:
                break
            end += 1
        yield lhs, body[match.end():end].strip()


def _first_ident(text):
    cleaned = re.sub(r"^\([^)]*\)\s*", "", str(text or "").strip())
    match = re.search(r"[A-Za-z_]\w*", cleaned)
    return match.group(0) if match else ""


def _string_argument(args):
    for argument in args or []:
        match = re.search(r'"([^"\\]{1,96})"', argument)
        if match:
            return match.group(1)
    return ""


def _calls(text):
    """Yield (callee, argument list, offset) for each call in one statement."""
    for match in CALL.finditer(text):
        name = match.group(1)
        if name in KEYWORDS:
            continue
        rest = text[match.end():]
        depth, end = 1, None
        for position, char in enumerate(rest):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    end = position
                    break
        if end is None:
            continue
        yield name, ct._split(rest[:end]), match.start()


def _source_of(ida, name, args):
    """Classify the source instead of assuming every unknown helper is input."""
    classification = source_catalog.classify(ida, name, args)
    parameter = _string_argument(args)
    if classification == "request_api":
        return {"api": name, "kind": "external_direct", "param": parameter}
    if classification == "request_getter":
        return {"api": name, "kind": "external_input_candidate", "param": parameter,
                "induced": True}
    if classification == "config_api":
        return {"api": name, "kind": "configuration_unverified", "param": parameter}
    if name in RETURN_SOURCES:
        return {"api": name, "kind": "external_direct", "param": parameter}
    if name.lower().startswith(("sub_", "fun_")):
        return {"api": name, "kind": "controllability_unverified", "param": parameter}
    return None


def _guard(lines, start, end):
    if not isinstance(start, int) or not isinstance(end, int) or start >= end:
        return ""
    kept = []
    for line in lines[start + 1:end]:
        body = (line.get("text") or "").strip()
        if body:
            kept.append(body)
    return "\x00".join(kept)[:4000]


def _memory(api, args, capacities):
    memory = {}
    destination = _first_ident(args[0]) if args else ""
    if destination:
        info = capacities.get(destination) or {}
        memory["destination"] = {"name": destination}
        if info.get("capacity"):
            memory["destination"].update({"capacity_bytes": info["capacity"],
                                          "capacity_status": "local_array",
                                          "storage": info.get("storage")})
    if api in {"memcpy", "memmove", "strncpy", "strncat", "snprintf"} and len(args) >= 3:
        length = (args[2] if api != "snprintf" else args[1]).strip()
        memory["length_expression"] = length
        memory["bounded"] = bool(ct.CONST_LEN.fullmatch(length))
    return memory


def _wrapper_inner(ida, wrapper, actual, outer_args):
    """Map the tainted outer argument to the inner sink call position."""
    code = ct._decompile_text(ida, wrapper)
    if not code:
        return None
    params = ct._param_names(code)
    body = code.split("{", 1)[1] if "{" in code else code
    for name, arguments, _ in _calls(body):
        if name != actual:
            continue
        result = {"args": arguments, "code": name + "(" + ", ".join(arguments) + ")",
                  "params": params, "positions": {}}
        for outer_index in range(len(outer_args or [])):
            parameter = params[outer_index] if outer_index < len(params) else ""
            inner = next((position for position, argument in enumerate(arguments)
                          if parameter and re.search(rf"\b{re.escape(parameter)}\b", argument)), None)
            result["positions"][outer_index] = inner
        return result
    return None


def _track_buffer_write(env, api, args, line, indent):
    if api not in BUFFER_WRITES or not args:
        return
    destination = _first_ident(args[0])
    if not destination:
        return
    if api == "memset":
        if destination in env and indent <= env[destination].get("indent", 0):
            env.pop(destination, None)
        return
    if api == "sscanf":
        for argument in args[2:]:
            variable = _first_ident(argument)
            if variable in env and indent <= env[variable].get("indent", 0):
                env.pop(variable, None)
        return
    tainted = [name for name in _idents(" ".join(args[1:])) if name in env]
    if tainted:
        base = env[tainted[0]]
        entry = dict(base, indent=indent, propagation=list(base.get("propagation") or []) + [destination])
        if api in {"strncpy", "memcpy", "snprintf"}:
            length = (args[2] if api != "snprintf" else args[1]).strip()
            value = ct.int_constant(length) if ct.CONST_LEN.fullmatch(length) else None
            if value is not None:
                entry["bounded"] = min(entry.get("bounded") or 1 << 30, value)
        env[destination] = entry
    elif destination in env and indent <= env[destination].get("indent", 0):
        env.pop(destination, None)


def _apply_assignment(ida, env, lhs, rhs, line, indent):
    for name, args, _ in _calls(rhs):
        source = _source_of(ida, name, args)
        if source:
            env[lhs] = dict(source, line=line, indent=indent, propagation=[lhs],
                            numeric=False, bounded=None)
            return
    tainted = [name for name in _idents(rhs) if name in env]
    if tainted:
        if lhs in env and indent > env[lhs].get("indent", 0):
            return
        base = env[tainted[0]]
        env[lhs] = dict(base, indent=indent,
                        propagation=list(base.get("propagation") or []) + [lhs],
                        numeric=bool(base.get("numeric")) or bool(NUMERIC.search(rhs)))
        return
    if lhs in env and indent <= env[lhs].get("indent", 0):
        env.pop(lhs, None)


def _emit(chains, seen, source, warp, actual, args, position, sink_line, lines,
          capacities, wrapper="", inner=None, verified=None):
    signature = (actual, position, source.get("api"), wrapper,
                 tuple(args or ()))
    if signature in seen:
        return
    seen.add(signature)
    memory = _memory(actual, args, capacities)
    chains.append({
        "source": {"api": source.get("api"), "kind": source.get("kind"),
                   "index": source.get("line"), "code": "", "source_param": source.get("param"),
                   "weak": bool(source.get("induced")) or
                           source.get("kind") == "external_wrapper_unresolved"},
        "sink": {"api": actual, "arguments": list(args or ()),
                 "argument_index": position, "via": warp, "index": sink_line,
                 "sink_category": "ci" if actual in {"doSystemCmd", "system", "popen"} else "bof",
                 "code": (inner or {}).get("code", ""),
                 "wrapper": wrapper, "induced_sink": bool(wrapper)},
        "induced_source": bool(source.get("induced")),
        "numeric_narrowed": bool(source.get("numeric")),
        "taint_killed": False,
        "bounded_source": source.get("bounded"),
        "sink_verified": verified,
        "propagation": [{"via": name} for name in source.get("propagation") or []],
        "guard": _guard(lines, source.get("line"), sink_line),
        "memory_write": memory,
        "chain_engine": "statement",
    })


def analyze(ida, address, wrapper_cache=None):
    wrapper_cache = wrapper_cache if wrapper_cache is not None else {}
    info = ida.execute("decompiler_info", {"address": address})
    lines = info.get("lines") or []
    capacities = ct._capacities(lines)
    env, chains, seen = {}, [], set()
    for line_index, line in enumerate(lines):
        text = line.get("text") or ""
        body = text.strip()
        if not body:
            continue
        indent = len(text) - len(text.lstrip())
        assignment = ASSIGN.match(body)
        for left, right in _assignments_in(body):
            _apply_assignment(ida, env, left, right, line_index, indent)
        for name, args, _ in _calls(body):
            actual, wrapper, inner = None, "", None
            if name in SINKS:
                actual = name
            else:
                target = ct._wrapper_target(ida, name, wrapper_cache)
                if target:
                    actual, wrapper = target, name
                else:
                    _track_buffer_write(env, name, args, line_index, indent)
                    continue
            if wrapper and actual != name:
                inner = _wrapper_inner(ida, name, actual, args)
            for position, argument in enumerate(args):
                tainted = [variable for variable in _idents(argument) if variable in env]
                inline = None
                if not tainted:
                    # Source called directly inside the sink argument:
                    #   strcpy(dst, websGetVar(a1, "x"))
                    for inner_name, inner_args, _ in _calls(argument):
                        found = _source_of(ida, inner_name, inner_args)
                        if found:
                            inline = dict(found, line=line_index, indent=indent,
                                          propagation=[], numeric=False, bounded=None)
                            break
                if not tainted and inline is None:
                    continue
                source = env[tainted[0]] if tainted else inline
                warp = tainted[0] if tainted else (_first_ident(argument) or "inline")
                if inner is not None and inner["positions"].get(position) is not None:
                    inner_args = list(inner["args"])
                    inner_position = inner["positions"][position]
                    _emit(chains, seen, source, warp, actual, inner_args,
                          inner_position, line_index, lines, capacities, wrapper, inner,
                          verified=True)
                elif inner is not None:
                    # The wrapper never passes this argument to its sink.
                    _emit(chains, seen, source, warp, actual, args,
                          position, line_index, lines, capacities, wrapper, inner,
                          verified=False)
                else:
                    _emit(chains, seen, source, warp, actual, args,
                          position, line_index, lines, capacities, wrapper, inner)
            _track_buffer_write(env, name, args, line_index, indent)
    return chains

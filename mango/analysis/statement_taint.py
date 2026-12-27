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
from fnmatch import fnmatchcase

from mango.analysis.flow_analysis import RETURN_SOURCES, SINKS, OUT_SINKS
from mango.analysis import ctree_taint as ct
from mango.analysis import source_catalog

ASSIGN = ct.ASSIGN
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
NUMERIC = re.compile(r"\b(?:atoi|strtol|strtoul|atol)\s*\(")
KEYWORDS = {"if", "else", "for", "while", "do", "switch", "return", "goto",
            "sizeof", "int", "char", "void", "unsigned", "signed", "short",
            "long", "const", "struct", "BYTE", "DWORD", "WORD", "true", "false"}
BUFFER_WRITES = {"strcpy", "strncpy", "memcpy", "strcat", "sprintf", "vsprintf",
                 "snprintf", "memset", "sscanf", "memmove", "strncat"}
NUMERIC_CALLS = {"atoi", "atol", "atoll", "strtol", "strtoul", "strtoll",
                 "strtoull", "strtoimax", "strtoumax"}
# Calls whose return value is a pointer derived from a tainted argument.
TAINT_RETURNERS = {"strdup", "strndup", "strchr", "strrchr", "strstr",
                   "strpbrk", "memchr", "strtok", "strtok_r",
                   "basename", "dirname"}
# libc calls that content-filter a string (their presence in a validator is
# what makes it a filter rather than an authentication/token check).
CONTENT_CHECKS = {"strchr", "strrchr", "strstr", "strpbrk", "strcspn", "strspn"}
INJECTION_CHARS = {10, 13, 34, 36, 38, 39, 59, 60, 62, 96, 124}
ASSIGN_ANY = re.compile(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*")


def _idents(text):
    # String literals are not variable references: a variable named ``s`` must
    # not be found inside "%s".
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', " ", str(text or ""))
    cleaned = re.sub(r"'(?:\\.|[^'\\])*'", " ", cleaned)
    return {name for name in IDENT.findall(cleaned) if name not in KEYWORDS}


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


def _sole_call_name(rhs):
    """Return the callee when the whole right-hand side is one call."""
    text = str(rhs or "").strip()
    while True:
        stripped = re.sub(r"^\(\s*[^()]*\)\s*", "", text)
        if stripped == text:
            break
        text = stripped.strip()
    match = re.match(r"([A-Za-z_]\w*)\s*\(", text)
    if not match:
        return ""
    depth = 0
    for position in range(match.end() - 1, len(text)):
        char = text[position]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return match.group(1) if not text[position + 1:].strip() else ""
    return ""


def _injection_literal(text):
    """Whether an argument list tests for shell/XSS metacharacters."""
    tail = str(text or "")
    for match in re.finditer(r"\b(0x[0-9a-fA-F]+|\d+)\b", tail):
        try:
            if int(match.group(1), 0) in INJECTION_CHARS:
                return True
        except ValueError:
            continue
    for match in re.finditer(r'"([^"]+)"', tail):
        value = match.group(1)
        if any(char in value for char in ";&|`$<>") or "<script" in value.lower():
            return True
    for match in re.finditer(r"'(.)'", tail):
        if match.group(1) in ";&|`$<>":
            return True
    return False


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


def _source_of(ida, name, args, writable_keys=None, return_sources=None):
    """Classify the source instead of assuming every unknown helper is input."""
    classification = source_catalog.classify(ida, name, args)
    parameter = _string_argument(args)
    if classification == "request_api":
        return {"api": name, "kind": "external_direct", "param": parameter}
    if classification == "request_getter":
        return {"api": name, "kind": "external_input_candidate", "param": parameter,
                "induced": True}
    if classification == "config_api":
        patterns = (writable_keys or {}).get(name)
        if patterns:
            key = _string_argument(args or [])
            if key and any(fnmatchcase(key, pattern) for pattern in patterns):
                return {"api": name, "kind": "external_input_candidate", "param": parameter}
        return {"api": name, "kind": "configuration_unverified", "param": parameter}
    if name in (RETURN_SOURCES if return_sources is None else return_sources):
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


def _is_validator(ida, name):
    """True when the helper is a boolean content filter (not an auth check).

    Firmware handlers often run request strings through a helper that rejects
    XSS / shell metacharacters (e.g. TRENDnet's sub_3FAE8).  Such a helper is
    a filter: it inspects the string against character/pattern literals and
    returns 0/1, whereas a token/nonce check compares against NVRAM or a
    stored value and does not contain these character inspections.
    """
    cache = getattr(ida, "_statement_validator_cache", None)
    if cache is None:
        cache = {}
        ida._statement_validator_cache = cache
    if name in cache:
        return cache[name]
    result = False
    try:
        code = ct._decompile_text(ida, name)
        if code and len(code) <= 8000 and len(code.splitlines()) <= 160:
            body = code.split("{", 1)[1] if "{" in code else code
            params = ct._param_names(code)
            returns = [item.strip() for item in
                       re.findall(r"\breturn\b([^;]*)", body)]
            has_zero = any(item == "0" for item in returns)
            has_one = any(item == "1" for item in returns)
            if params and has_zero and has_one:
                checks = 0
                for call_name, args, _ in _calls(body):
                    if call_name not in CONTENT_CHECKS or len(args) < 2:
                        continue
                    if not any(re.search(rf"\b{re.escape(parameter)}\b", args[0])
                               for parameter in params):
                        continue
                    tail = " ".join(args[1:])
                    if _injection_literal(tail):
                        checks += 1
                result = checks >= 2
    except Exception:
        result = False
    cache[name] = result
    return result


def _guard_validator(ida, chain):
    """Name of a content filter applied to the tainted value in the guard."""
    guard = str(chain.get("guard") or "")
    if not guard:
        return ""
    names = {str(item.get("via")) for item in chain.get("propagation") or []
             if item.get("via")}
    sink = chain.get("sink") or {}
    if sink.get("via"):
        names.add(str(sink.get("via")))
    if not names:
        return ""
    for line in guard.split("\x00"):
        body = line.strip()
        if not body or not re.search(r"\b(?:if|while)\s*\(", body):
            continue
        for call_name, args, _ in _calls(body):
            if call_name in KEYWORDS or call_name in SINKS:
                continue
            tainted = any(name in names for argument in args
                          for name in _idents(argument))
            if not tainted:
                continue
            if call_name.lower().startswith(("sub_", "fun_")):
                if _is_validator(ida, call_name):
                    return call_name
            elif call_name in CONTENT_CHECKS and len(args) >= 2:
                tail = " ".join(args[1:])
                if _injection_literal(tail):
                    return call_name
    return ""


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
        source_names = [name for name in _idents(args[0]) if name in env] if args else []
        for argument in args[2:]:
            variable = _first_ident(argument)
            if not variable:
                continue
            if source_names:
                # The input string is written into the destination buffers, so
                # they now carry the tainted data even though the taint was on
                # the input side of the call.
                base = env[source_names[0]]
                env[variable] = dict(base, indent=indent,
                                     propagation=list(base.get("propagation") or []) + [variable],
                                     numeric=False)
            elif variable in env and indent <= env[variable].get("indent", 0):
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


def _apply_assignment(ida, env, lhs, rhs, line, indent, writable_keys=None,
                      return_sources=None):
    calls = list(_calls(rhs))
    for name, args, _ in calls:
        source = _source_of(ida, name, args, writable_keys, return_sources)
        if source:
            env[lhs] = dict(source, line=line, indent=indent, propagation=[lhs],
                            numeric=False, bounded=None)
            return
    sole = _sole_call_name(rhs)
    if (sole and sole.lower() not in NUMERIC_CALLS
            and sole.lower() not in TAINT_RETURNERS):
        # ``v = nvram_set("x", tainted)`` returns a status, not the argument.
        # Propagating taint through arbitrary call return values creates fake
        # chains (e.g. NtpDstEnd -> v16 reused after nvram_set).
        if lhs in env and indent <= env[lhs].get("indent", 0):
            env.pop(lhs, None)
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


def _apply_helper_assignment(env, lhs, rhs, indent):
    """Assignment inside a helper: only propagate already-seeded taint."""
    sole = _sole_call_name(rhs)
    if (sole and sole.lower() not in NUMERIC_CALLS
            and sole.lower() not in TAINT_RETURNERS):
        if lhs in env and indent <= env[lhs].get("indent", 0):
            env.pop(lhs, None)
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


def _helper_info(ida, name):
    cache = getattr(ida, "_statement_helper_cache", None)
    if cache is None:
        cache = {}
        ida._statement_helper_cache = cache
    if name in cache:
        return cache[name]
    entry = {"params": [], "lines": [], "capacities": {}}
    try:
        function = ida.execute("function_by_name", {"name": name})
        address = function.get("address") if isinstance(function, dict) else function
    except Exception:
        address = None
    if address:
        code = ct._decompile_text(ida, name)
        entry["params"] = ct._param_names(code)
        try:
            info = ida.execute("decompiler_info", {"address": address})
            entry["lines"] = info.get("lines") or []
        except Exception:
            entry["lines"] = []
        entry["capacities"] = ct._capacities(entry["lines"])
    cache[name] = entry
    return entry


def _helper_chains(ida, name, args, outer_env, outer_lines, outer_line_index,
                   depth, stack):
    """Propagate tainted arguments into a helper and find sinks inside it.

    This is the cross-function part of the statement engine: the helper's
    parameters are seeded with the caller's taint, its statements are walked
    like a normal function, and every sink reached by a seeded parameter is
    reported with the real inner call arguments (sink_verified=True).
    """
    if depth <= 0 or name in stack:
        return []
    info = _helper_info(ida, name)
    lines = info.get("lines") or []
    params = info.get("params") or []
    if not lines:
        return []
    env = {}
    for position, argument in enumerate(args or []):
        tainted = [variable for variable in _idents(argument) if variable in outer_env]
        if not tainted or position >= len(params) or not params[position]:
            continue
        base = outer_env[tainted[0]]
        parameter = params[position]
        entry = dict(base, indent=0,
                     propagation=list(base.get("propagation") or []) + [parameter],
                     numeric=bool(base.get("numeric")),
                     bounded=base.get("bounded"))
        entry["outer_index"] = base.get("outer_index", position)
        env[parameter] = entry
    if not env:
        return []
    capacities = info.get("capacities") or {}
    out, seen = [], set()
    stack = stack | {name}
    for line_index, line in enumerate(lines):
        text = line.get("text") or ""
        body = text.strip()
        if not body:
            continue
        indent = len(text) - len(text.lstrip())
        for left, right in _assignments_in(body):
            _apply_helper_assignment(env, left, right, indent)
        for call_name, call_args, _ in _calls(body):
            if call_name in SINKS:
                for position, argument in enumerate(call_args):
                    tainted = [variable for variable in _idents(argument) if variable in env]
                    if not tainted:
                        continue
                    source = env[tainted[0]]
                    inner_guard = _guard(lines, 0, line_index)
                    outer_guard = _guard(outer_lines, source.get("line"), outer_line_index)
                    guard_text = "\x00".join(item for item in (outer_guard, inner_guard) if item)
                    _emit(out, seen, source, tainted[0], call_name, call_args, position,
                          line_index, lines, capacities, wrapper="", inner=None,
                          verified=True, guard_text=guard_text, helper=name)
            else:
                if depth > 1 and any(variable in env for argument in call_args
                                     for variable in _idents(argument)):
                    out.extend(_helper_chains(ida, call_name, call_args, env, lines,
                                              line_index, depth - 1, stack))
            _track_buffer_write(env, call_name, call_args, line_index, indent)
    return out


def _emit(chains, seen, source, warp, actual, args, position, sink_line, lines,
          capacities, wrapper="", inner=None, verified=None, guard_text=None, helper="",
          deep=False):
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
                 "wrapper": wrapper, "induced_sink": bool(wrapper),
                 "helper": helper or None, "deep_verified": bool(deep)},
        "induced_source": bool(source.get("induced")),
        "numeric_narrowed": bool(source.get("numeric")),
        "taint_killed": False,
        "bounded_source": source.get("bounded"),
        "sink_verified": verified,
        "propagation": [{"via": name} for name in source.get("propagation") or []],
        "guard": guard_text if guard_text is not None else _guard(lines, source.get("line"), sink_line),
        "memory_write": memory,
        "chain_engine": "statement",
        "outer_parameter_index": source.get("outer_index"),
        "validated": None,
    })


def analyze(ida, address, wrapper_cache=None, api_profile=None):
    wrapper_cache = wrapper_cache if wrapper_cache is not None else {}
    profile = api_profile or {}
    out_sinks = dict(OUT_SINKS)
    out_sinks.update({name: index for name, index in
                      (profile.get("out_sinks") or {}).items() if isinstance(index, int)})
    copy_wrappers = {}
    for name, spec in (profile.get("copy_wrappers") or {}).items():
        if not isinstance(spec, dict):
            raise ValueError(f"invalid copy_wrappers.{name}")
        source_index = spec.get("source_index")
        destination_index = spec.get("destination_index")
        if (type(source_index) is not int or type(destination_index) is not int
                or source_index < 0 or destination_index < 0):
            raise ValueError(f"invalid argument index for copy_wrappers.{name}")
        copy_wrappers[name] = (source_index, destination_index)
    writable_keys = {}
    for name, keys in (profile.get("configuration_writable_keys") or {}).items():
        if isinstance(keys, list):
            writable_keys[name] = tuple(str(key) for key in keys)
    # Per-firmware API profiles may declare vendor request getters (for
    # example a SOBJ/URI accessor) as return sources.  Keep them scoped to
    # this analysis instead of mutating the generic source catalog.
    return_sources = frozenset(RETURN_SOURCES) | frozenset(
        name for name in (profile.get("return_sources") or [])
        if isinstance(name, str))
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
            _apply_assignment(ida, env, left, right, line_index, indent,
                              writable_keys, return_sources)
        for name, args, _ in _calls(body):
            if name in out_sinks:
                index = out_sinks[name]
                source = _source_of(ida, name, args, writable_keys,
                                    return_sources)
                # Only a reviewed writable config key (or an externally
                # classified source) should create an out-param chain. Doing
                # it for every config read floods the chain ledger and can
                # replace earlier review-tier evidence with config demotions.
                if (source and source.get("kind") != "configuration_unverified"
                        and index < len(args)):
                    dest = _first_ident(args[index])
                    if dest:
                        entry = dict(source, line=line_index, indent=indent,
                                     propagation=[dest], numeric=False, bounded=None)
                        before = len(chains)
                        _emit(chains, seen, entry, dest, name, args, index,
                              line_index, lines, capacities)
                        if len(chains) > before:
                            chain = chains[-1]
                            chain["sink"]["out_param_sink"] = True
                            info_cap = capacities.get(dest) or {}
                            destination = {"name": dest}
                            if info_cap.get("capacity"):
                                destination.update({
                                    "capacity_bytes": info_cap["capacity"],
                                    "capacity_status": "local_array",
                                    "storage": info_cap.get("storage")})
                            chain["memory_write"] = {
                                "api": name, "destination": destination,
                                "direction": ("into_local_buffer"
                                              if destination.get("capacity_bytes")
                                              else "destination_not_local_buffer"),
                                "length_expression": None,
                                "bounds_verdict": "unverified"}
                        env[dest] = entry
                        continue
            if name in copy_wrappers:
                source_index, destination_index = copy_wrappers[name]
                if source_index < len(args) and destination_index < len(args):
                    tainted_vars = [variable for variable in _idents(args[source_index])
                                    if variable in env]
                    if tainted_vars:
                        # A reviewed custom copy loop: source arg -> destination
                        # arg. Emit it with the strcpy schema so keep rules see
                        # a dangerous sink, but keep the real wrapper name for
                        # provenance. argument_index is the source position in
                        # the canonical (destination, source) argument list.
                        canonical_args = [args[destination_index], args[source_index]]
                        for variable in tainted_vars:
                            _emit(chains, seen, env[variable], variable, "strcpy",
                                  canonical_args, 1, line_index, lines, capacities,
                                  wrapper=name, verified=True)
                        _track_buffer_write(env, name, args, line_index, indent)
                    continue
            actual, wrapper, inner = None, "", None
            if name in SINKS:
                actual = name
            else:
                tainted_call = any(variable in env for argument in args
                                   for variable in _idents(argument))
                if tainted_call:
                    helper_out = _helper_chains(ida, name, args, env, lines,
                                                line_index, depth=1, stack=set())
                    if helper_out:
                        for chain in helper_out:
                            signature = (chain["sink"]["api"],
                                         chain["sink"].get("argument_index"),
                                         chain["source"].get("api"),
                                         chain["sink"].get("wrapper") or "",
                                         tuple(chain["sink"].get("arguments") or ()))
                            if signature not in seen:
                                seen.add(signature)
                                chains.append(chain)
                        _track_buffer_write(env, name, args, line_index, indent)
                        continue
                target = ct._wrapper_target(ida, name, wrapper_cache)
                if target:
                    actual, wrapper = target, name
                else:
                    _track_buffer_write(env, name, args, line_index, indent)
                    continue
            if wrapper and actual != name:
                inner = _wrapper_inner(ida, name, actual, args)
            deep_positions = set()
            if wrapper and inner is None and actual in {"strcpy", "strcat"}:
                # A thin forwarding helper can hide the sink one level deeper
                # (sub_B6E08 -> initIpAddrInfo -> strcpy). For plain copy sinks
                # there is no format ambiguity, so verifying the tainted
                # argument reaches the inner copy is safe; only registered
                # handlers may be confirmed from such a two-hop chain.
                try:
                    deep_chains = _helper_chains(ida, wrapper, args, env, lines,
                                                 line_index, depth=2, stack=set())
                except Exception:
                    deep_chains = []
                for deep_chain in deep_chains:
                    if (deep_chain.get("sink", {}).get("api") == actual
                            and deep_chain.get("sink_verified") is True
                            and isinstance(deep_chain.get("outer_parameter_index"), int)):
                        deep_positions.add(deep_chain["outer_parameter_index"])
            for position, argument in enumerate(args):
                tainted = [variable for variable in _idents(argument) if variable in env]
                inline = None
                if not tainted:
                    # Source called directly inside the sink argument:
                    #   strcpy(dst, websGetVar(a1, "x"))
                    for inner_name, inner_args, _ in _calls(argument):
                        found = _source_of(ida, inner_name, inner_args,
                                           writable_keys, return_sources)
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
                    deep = position in deep_positions
                    _emit(chains, seen, source, warp, actual, args,
                          position, line_index, lines, capacities, wrapper, inner,
                          verified=True if deep else None, deep=deep)
            _track_buffer_write(env, name, args, line_index, indent)
    for chain in chains:
        validator = _guard_validator(ida, chain)
        if validator:
            chain["validated"] = validator
    return chains

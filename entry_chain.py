"""Entry-chain filter: a candidate must be reachable from a registered handler.

A function that no route/dispatcher references and that is only called from
other unreachable helpers cannot be triggered over HTTP, so it is not a
remotely exploitable finding. fwmap gets much of its precision from the same
idea (M1 -> M2 endpoints -> M3 only candidates); this module derives the entry
set from the binary itself instead of an external route file:

- a handler is "registered" when some function passes its address together with
  a string literal into a registration call (``register("name", (int)handler)``);
- a helper is reachable when one of its code callers is a registered handler.

Everything is cached on the IDA handle, so repeated checks are cheap.
"""
from __future__ import annotations

import re

REFERENCE = re.compile(r'"[^"]{2,}"')
ROUTE_QUERIES = ("/goform/", "/cgi-bin/", ".cgi", ".asp", "/boafrm/")
ROUTE_LITERAL = re.compile(r'"[^"]*(?:/goform/|/cgi-bin/|\.cgi|\.asp|/boafrm/)[^"]*"')
REGISTRATION_APIS = {"websFormDefine", "websAspDefine", "websUrlHandlerDefine",
                     "websFormRedirect", "register", "uiRegister"}
MIN_ROUTE_STRINGS = 5


def _calls(code):
    """Yield (callee, argument text) for each call in pseudocode."""
    for match in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", code or ""):
        depth, index = 1, match.end()
        while index < len(code) and depth:
            char = code[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            index += 1
        if depth == 0:
            yield match.group(1), code[match.end():index - 1]


def _registration_evidence(code, name):
    """A call that passes this function together with a name/route string."""
    if not code or not name:
        return False
    pattern = re.compile(rf"\b{re.escape(name)}\b")
    for api, arguments in _calls(code):
        if not pattern.search(arguments):
            continue
        if api in REGISTRATION_APIS or re.search(r'"[^"]+"', arguments):
            return True
    # Older Tenda builds register through a generic dispatcher call:
    #   sub_179A8("/goform", ..., (int)R7WebsSecurityHandler, ...)
    # The handler is cast to int in the argument list and the route strings
    # live elsewhere in the same function; keep accepting that shape.
    if re.search(rf"\(int\)\s*{re.escape(name)}\b", code) and re.search(r'"[^"]{2,}"', code):
        return True
    return False


def _address(ida, name):
    cache = getattr(ida, "_entry_address_cache", None)
    if cache is None:
        cache = {}
        ida._entry_address_cache = cache
    if name in cache:
        return cache[name]
    try:
        function = ida.execute("function_by_name", {"name": name})
    except Exception:
        function = None
    address = function.get("address") if isinstance(function, dict) else function
    cache[name] = address
    return address


def _xrefs(ida, address):
    cache = getattr(ida, "_entry_xref_cache", None)
    if cache is None:
        cache = {}
        ida._entry_xref_cache = cache
    if address in cache:
        return cache[address]
    try:
        refs = ida.execute("xrefs", {"address": address}) or []
    except Exception:
        refs = []
    if not isinstance(refs, list):
        refs = []
    cache[address] = refs
    return refs


def _code(ida, address):
    cache = getattr(ida, "_entry_code_cache", None)
    if cache is None:
        cache = {}
        ida._entry_code_cache = cache
    if address in cache:
        return cache[address]
    try:
        code = ida.execute("decompile", {"address": address})
    except Exception:
        code = ""
    text = code if isinstance(code, str) else str(code or "")
    cache[address] = text
    return text


def route_strings(ida):
    """Route-like string constants in the binary (cached, cheap).

    fwmap's M2 finds endpoints in two ways: a registration table and a
    string-compare chain. The strings common to both are the endpoint
    constants, so a bin with none of them gets no entry analysis at all.
    """
    cache = getattr(ida, "_entry_route_cache", None)
    if cache is None:
        cache = {}
        ida._entry_route_cache = cache
    if "strings" in cache:
        return cache["strings"]
    found = {}
    for query in ROUTE_QUERIES:
        try:
            result = ida.execute("strings", {"query": query}) or {}
        except Exception:
            continue
        data = result.get("data") if isinstance(result, dict) else result
        for item in data or []:
            if not isinstance(item, dict):
                continue
            address = item.get("address")
            text = str(item.get("string") or "")
            if address and text:
                found[address] = text
    cache["strings"] = found
    return found


def dispatchers(ida):
    """Functions that reference a route string: a registration call site or a
    strcmp-chain dispatcher."""
    cache = getattr(ida, "_entry_dispatcher_cache", None)
    if cache is None:
        cache = {}
        ida._entry_dispatcher_cache = cache
    if "map" in cache:
        return cache["map"]
    result = {}
    for address, text in route_strings(ida).items():
        for ref in _xrefs(ida, address):
            if not isinstance(ref, dict):
                continue
            function = ref.get("function") or {}
            name = function.get("name")
            if name:
                result.setdefault(name, text)
    cache["map"] = result
    return result


def available(ida, min_routes=MIN_ROUTE_STRINGS):
    """Whether the binary exposes an entry signal we can trust at all.

    No endpoint strings means the entry filter would be guessing; the pipeline
    then skips filtering instead of marking every candidate unreachable.
    """
    return len(route_strings(ida)) >= min_routes


def registered(ida, name):
    """Is this function passed to a registration call next to a route string?"""
    cache = getattr(ida, "_entry_registered_cache", None)
    if cache is None:
        cache = {}
        ida._entry_registered_cache = cache
    if name in cache:
        return cache[name]
    result = False
    address = _address(ida, name)
    if address:
        for ref in _xrefs(ida, address):
            caller = (ref or {}).get("function") or {}
            if not caller.get("address"):
                continue
            code = _code(ida, caller["address"])
            if _registration_evidence(code, name):
                result = True
                break
    cache[name] = result
    return result


def reachable(ida, name, address=None, depth=1):
    """True when the function is a registered handler or called by one."""
    return role(ida, name, address, depth)["role"] != "unreachable"


def role(ida, name, address=None, depth=1):
    """Classify the entry position: handler / called by a handler / unreachable.

    ``depth`` bounds how many call levels are followed upwards, so a helper used
    two frames below a registered handler is still recognised as reachable.
    """
    if registered(ida, name):
        return {"role": "handler", "via": name, "confidence": "medium",
                "strategy": "registration"}
    if depth <= 0:
        return {"role": "unreachable", "via": "", "confidence": "none",
                "strategy": "none"}
    address = address or _address(ida, name)
    if not address:
        return {"role": "unreachable", "via": "", "confidence": "none",
                "strategy": "none"}
    callers = {}
    for ref in _xrefs(ida, address):
        if not isinstance(ref, dict) or ref.get("type") != "code":
            continue
        function = ref.get("function") or {}
        caller = function.get("name")
        if caller:
            callers[caller] = function.get("address")
    # strcmp-chain strategy: a caller that compares route strings and calls
    # this function directly is entry evidence even without a registration
    # table (lower confidence than a registration).
    for caller, caller_address in sorted(callers.items()):
        if caller_address:
            code = _code(ida, caller_address)
            if ROUTE_LITERAL.search(code):
                return {"role": "handler_callee", "via": caller, "confidence": "low",
                        "strategy": "strcmp-chain"}
    for caller in sorted(callers):
        found = role(ida, caller, None, depth - 1)
        if found["role"] != "unreachable":
            return {"role": "handler_callee", "via": caller,
                    "confidence": found.get("confidence", "medium"),
                    "strategy": found.get("strategy", "registration")}
    return {"role": "unreachable", "via": "", "confidence": "none",
            "strategy": "none"}

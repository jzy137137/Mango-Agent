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
        # Registration signatures differ by compiler/version: some binaries
        # use ``register("route", (int)handler)``, others ``register("route",
        # handler)`` or an address-of / no-cast form. Match handler references
        # in argument position without assuming one cast style.
        pattern = re.compile(
            rf"(?:,\s*|\(\s*|\(\s*(?:int|unsigned\s+int|long|void\s*\*|char\s*\*)\s*\)\s*)"
            rf"&?\s*{re.escape(name)}\b"
        )
        for ref in _xrefs(ida, address):
            caller = (ref or {}).get("function") or {}
            if not caller.get("address"):
                continue
            code = _code(ida, caller["address"])
            if code and pattern.search(code) and REFERENCE.search(code):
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
        return {"role": "handler", "via": name}
    if depth <= 0:
        return {"role": "unreachable", "via": ""}
    address = address or _address(ida, name)
    if not address:
        return {"role": "unreachable", "via": ""}
    callers = {(ref or {}).get("function", {}).get("name")
               for ref in _xrefs(ida, address)
               if (ref or {}).get("type") == "code"}
    for caller in sorted(name for name in callers if name):
        found = role(ida, caller, None, depth - 1)
        if found["role"] != "unreachable":
            return {"role": "handler_callee", "via": caller}
    return {"role": "unreachable", "via": ""}

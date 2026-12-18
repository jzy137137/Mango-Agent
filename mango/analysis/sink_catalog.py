"""Sink induction in the style of fwmap's InduceSinks.

Firmware vendors wrap the command-execution primitives (``system``, ``popen``,
``doSystemCmd`` ...) in their own helpers. Those wrappers are not in any
hard-coded sink list, so a rule set that knows only the libc names misses
them on a new firmware. Starting from the known primitives and walking the
call graph backwards for a couple of hops makes the wrappers visible without
any vendor configuration.

The walk is lazy and cached per IDA handle: it only uses ``function_by_name``
and ``xrefs`` for the seed functions we actually care about.
"""
from __future__ import annotations

EXEC_SEEDS = {
    "system", "_system", "popen", "execve", "execv", "execl", "execlp", "execle",
    "execvp", "doSystem", "doSystemCmd", "CsteSystem", "twsystem",
    "rut_doSystemAction", "FCGI_popen", "rut_doSystem",
}
MAX_DEPTH = 2


def _address(ida, name):
    cache = getattr(ida, "_sink_address_cache", None)
    if cache is None:
        cache = {}
        ida._sink_address_cache = cache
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
    cache = getattr(ida, "_sink_xref_cache", None)
    if cache is None:
        cache = {}
        ida._sink_xref_cache = cache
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


def induced(ida, max_depth=MAX_DEPTH):
    """Map wrapper function name -> the command primitive it reaches."""
    cache = getattr(ida, "_sink_induced_cache", None)
    if cache is not None:
        return cache
    result = {}
    queue = []
    for seed in sorted(EXEC_SEEDS):
        address = _address(ida, seed)
        if address:
            queue.append((address, seed, 0))
    visited = set()
    while queue:
        address, via, depth = queue.pop(0)
        if depth >= max_depth or address in visited:
            continue
        visited.add(address)
        for ref in _xrefs(ida, address):
            if not isinstance(ref, dict) or ref.get("type") != "code":
                continue
            function = ref.get("function") or {}
            name = function.get("name")
            if not name or name in EXEC_SEEDS:
                continue
            if name not in result:
                result[name] = via
            caller_address = function.get("address")
            if caller_address and caller_address not in visited:
                queue.append((caller_address, via, depth + 1))
    ida._sink_induced_cache = result
    return result


def classify(ida, name):
    """Return the command primitive this wrapper reaches, or None."""
    if not name:
        return None
    return induced(ida).get(name)


def coverage(ida):
    """Diagnostic summary for reports: how many wrappers were induced."""
    mapping = induced(ida)
    return {"induced_sinks": len(mapping),
            "seeds": sorted(EXEC_SEEDS),
            "examples": sorted(mapping)[:10]}

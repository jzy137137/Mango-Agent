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

import bisect
import re
import struct

REFERENCE = re.compile(r'"[^"]{2,}"')
ROUTE_QUERIES = ("/goform/", "/cgi-bin/", ".cgi", ".asp", "/boafrm/")
ROUTE_LITERAL = re.compile(r'"[^"]*(?:/goform/|/cgi-bin/|\.cgi|\.asp|/boafrm/)[^"]*"')
ROUTE_SHAPE = re.compile(r"^[A-Za-z0-9_./*-]{1,128}$")
ROUTE_EXTENSION = re.compile(r"\.(?:cgi|asp|htm|html|js|css|gif|jpg|jpeg|png|ico)\*?$", re.I)
MIME_PREFIX = ("image/", "text/", "application/", "audio/", "video/")
REGISTRATION_APIS = {"websFormDefine", "websAspDefine", "websUrlHandlerDefine",
                     "websFormRedirect", "register", "uiRegister"}
MIN_ROUTE_STRINGS = 5
STRING_PAGE = 100
MAX_ROUTE_STRINGS = 300
IMAGE_CHUNK = 0x8000
MAX_IMAGE_READ_BYTES = 32 * 1024 * 1024
TABLE_WINDOW = 8


def _route_like(text):
    body = str(text or "").strip()
    if not body or not ROUTE_SHAPE.match(body):
        return False
    if body.startswith("/"):
        return True
    if ROUTE_EXTENSION.search(body):
        return True
    if body.startswith(("goform/", "cgi-bin/", "boafrm/")):
        return True
    if body.endswith("*") and not body.lower().startswith(MIME_PREFIX):
        return True
    return False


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
        collected = {}
        offset = 0
        used_rpc = False
        if hasattr(ida, "rpc"):
            for _ in range(MAX_ROUTE_STRINGS // STRING_PAGE):
                try:
                    result = ida.rpc("list_strings_filter", {
                        "offset": offset, "count": STRING_PAGE, "filter": query}) or {}
                except Exception:
                    break
                used_rpc = True
                data = result.get("data") if isinstance(result, dict) else result
                if not data:
                    break
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    address = item.get("address")
                    text = str(item.get("string") or "")
                    if address and _route_like(text):
                        collected[address] = text
                offset = result.get("next_offset") if isinstance(result, dict) else None
                if offset is None:
                    break
        if not used_rpc:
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
                if address and _route_like(text):
                    collected[address] = text
        found.update(collected)
    cache["strings"] = found
    return found


def _image_bytes(ida):
    """Whole image bytes for data-table scanning (cached on the IDA handle)."""
    cache = getattr(ida, "_entry_image_cache", None)
    if cache is not None:
        return cache
    meta = {}
    try:
        if hasattr(ida, "metadata"):
            meta = ida.metadata() or {}
        elif hasattr(ida, "rpc"):
            meta = ida.rpc("get_metadata", {}) or {}
    except Exception:
        meta = {}
    if not isinstance(meta, dict):
        meta = {}
    try:
        base = int(str(meta.get("base") or "0"), 0)
        size = int(str(meta.get("size") or "0"), 0)
        filesize = int(str(meta.get("filesize") or "0"), 0)
    except ValueError:
        base, size, filesize = 0, 0, 0
    # Some IDA builds report a wrapped/segment-extended size for MIPS images
    # (DIR-825: size=0xfcf0e10 for a 0x84970-byte file).  Reading that many
    # 32-KiB chunks takes minutes per function and yields mostly zero padding.
    # The on-disk image is the useful bound for the data-table scan.
    if filesize and (size <= 0 or size > filesize):
        size = filesize
    if size > MAX_IMAGE_READ_BYTES:
        size = MAX_IMAGE_READ_BYTES
    result = (0, b"")
    if base and size and hasattr(ida, "rpc"):
        buf = bytearray()
        cursor = base
        while cursor < base + size:
            length = min(IMAGE_CHUNK, base + size - cursor)
            try:
                raw = ida.rpc("read_memory_bytes", {
                    "memory_address": hex(cursor), "size": length})
                text = raw if isinstance(raw, str) else str(raw or "")
                data = bytes(int(item, 16) for item in text.split())
            except Exception:
                data = b""
            buf.extend(data[:length].ljust(length, b"\x00"))
            cursor += length
        result = (base, bytes(buf))
    ida._entry_image_cache = result
    return result


def _function_starts(ida):
    """Function start address -> name (imports and library stubs skipped)."""
    cache = getattr(ida, "_entry_function_cache", None)
    if cache is not None:
        return cache
    starts = {}
    ranges = []
    offset = 0
    for _ in range(80):
        try:
            page = ida.execute("functions", {"offset": offset, "count": 100}) or {}
        except Exception:
            break
        data = page.get("data") if isinstance(page, dict) else page
        if not data:
            break
        for item in data:
            if not isinstance(item, dict):
                continue
            try:
                value = int(str(item.get("address") or ""), 16)
            except ValueError:
                continue
            name = str(item.get("name") or "")
            if name.startswith("__imp_") or name.startswith("."):
                continue
            starts[value] = name
            try:
                length = int(str(item.get("size") or "0"), 16)
            except ValueError:
                length = 0
            ranges.append((value, value + max(length, 1)))
        offset = page.get("next_offset") if isinstance(page, dict) else None
        if offset is None:
            break
    ida._entry_function_cache = starts
    ida._entry_function_ranges = sorted(ranges)
    return starts


def _inside_function(ida, address):
    ranges = getattr(ida, "_entry_function_ranges", None)
    if ranges is None:
        _function_starts(ida)
        ranges = getattr(ida, "_entry_function_ranges", None) or []
    if not ranges:
        return False
    starts = getattr(ida, "_entry_function_range_starts", None)
    if starts is None or len(starts) != len(ranges):
        starts = [item[0] for item in ranges]
        ida._entry_function_range_starts = starts
    index = bisect.bisect_right(starts, address) - 1
    return index >= 0 and ranges[index][0] <= address < ranges[index][1]


def _image_string(raw, base, address, limit=128):
    """Resolve a pointer into the image to a route-shaped string, if any."""
    if not base or not address:
        return ""
    offset = address - base
    if offset < 0 or offset >= len(raw):
        return ""
    end = raw.find(b"\x00", offset, min(len(raw), offset + limit))
    if end < 0:
        end = min(len(raw), offset + limit)
    text = raw[offset:end].decode("ascii", "ignore")
    return text if _route_like(text) else ""


def _table_is_dispatcher(ida, address):
    for ref in _xrefs(ida, hex(address)):
        function = (ref or {}).get("function") or {}
        caller = function.get("address")
        if caller and ROUTE_LITERAL.search(_code(ida, caller)):
            return True
    return False


def table_handlers(ida):
    """Handlers found in data tables: (route string pointer, function pointers).

    Some firmwares (TRENDnet) register pages through a static array of records
    ``{char *pattern; ...; handler_a; handler_b; handler_c}`` instead of a
    registration call. xrefs do not reveal those slots, so the image is read
    once and scanned for pointers to route strings followed by function starts.

    Also handles plain function-pointer tables (runs of function starts) when
    the table is referenced by a function that also contains route strings.
    """
    cache = getattr(ida, "_entry_table_cache", None)
    if cache is not None:
        return cache
    handlers = {}
    if hasattr(ida, "rpc"):
        try:
            base, raw = _image_bytes(ida)
            starts = _function_starts(ida)
            routes = {int(address, 16): text
                      for address, text in route_strings(ida).items()
                      if str(address).lower().startswith("0x")}
            if base and raw and starts and routes and len(raw) >= 4:
                count = len(raw) // 4
                words = None
                for endian in ("<", ">"):
                    candidate = struct.unpack(f"{endian}{count}I", raw[:count * 4])
                    if any(word in routes for word in candidate):
                        words = candidate
                        break
                if words is not None:
                    for index, word in enumerate(words):
                        route = routes.get(word)
                        if route is None:
                            continue
                        if _inside_function(ida, base + index * 4):
                            # literal pools inside functions also hold string
                            # pointers; a handler table lives in data.
                            continue
                        for delta in range(1, TABLE_WINDOW + 1):
                            position = index + delta
                            if position < 0 or position >= len(words):
                                continue
                            value = words[position]
                            if value in routes:
                                continue
                            name = starts.get(value)
                            if name:
                                handlers.setdefault(value, {
                                    "name": name, "route": route,
                                    "confidence": "medium", "strategy": "data-table"})
                    # Table entries may carry route patterns that the string
                    # queries do not return (e.g. "backdoor*", "goform/...",
                    # image globs) or point into the middle of a longer string
                    # ("wps.asp" inside "wps/wps.asp*"). Resolve the preceding
                    # words straight from the image instead of requiring the
                    # address to be in route_strings().
                    for index, word in enumerate(words):
                        if word not in starts:
                            continue
                        if _inside_function(ida, base + index * 4):
                            continue
                        route_text = ""
                        for back in range(1, TABLE_WINDOW + 1):
                            position = index - back
                            if position < 0:
                                break
                            if _inside_function(ida, base + position * 4):
                                break
                            value = words[position]
                            if value in routes:
                                route_text = routes[value]
                                break
                            resolved = _image_string(raw, base, value)
                            if resolved:
                                route_text = resolved
                                break
                        if route_text:
                            handlers.setdefault(word, {
                                "name": starts[word], "route": route_text,
                                "confidence": "medium", "strategy": "data-table"})
                    position = 0
                    while position < len(words):
                        if words[position] in starts:
                            end = position
                            while end < len(words) and words[end] in starts:
                                end += 1
                            if end - position >= 4:
                                table_address = base + position * 4
                                if _table_is_dispatcher(ida, table_address):
                                    for slot in range(position, end):
                                        value = words[slot]
                                        handlers.setdefault(value, {
                                            "name": starts[value], "route": None,
                                            "confidence": "low",
                                            "strategy": "function-pointer-table"})
                            position = end
                        else:
                            position += 1
        except Exception:
            handlers = {}
    ida._entry_table_cache = handlers
    return handlers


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
    if len(route_strings(ida)) >= min_routes:
        return True
    return bool(table_handlers(ida))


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


def _named_multicall_entry(ida, name, address):
    """A named ``*_main`` function reached through a dispatch data table.

    Multi-call CGI helpers (one executable selected by argv[0]) commonly name
    their applet entry points ``foo_main`` and keep their addresses in a data
    table.  Such entries have data references but no ordinary code callers,
    so caller-walking alone would call them unreachable.  This is a low
    confidence structural signal: the name must end in ``_main`` (but not be
    the ordinary ``main``) and the function must have at least one data xref.
    """
    if not name or name == "main" or not name.endswith("_main"):
        return False
    addr = address or _address(ida, name)
    if not addr:
        return False
    return any(isinstance(ref, dict) and ref.get("type") == "data"
               for ref in _xrefs(ida, addr))


def role(ida, name, address=None, depth=1):
    """Classify the entry position: handler / called by a handler / unreachable.

    ``depth`` bounds how many call levels are followed upwards, so a helper used
    two frames below a registered handler is still recognised as reachable.
    """
    if registered(ida, name):
        return {"role": "handler", "via": name, "confidence": "medium",
                "strategy": "registration"}
    if _named_multicall_entry(ida, name, address):
        return {"role": "handler", "via": name, "confidence": "low",
                "strategy": "named-main"}
    table = table_handlers(ida)
    if table:
        start = _address(ida, name) or address
        try:
            key = int(str(start), 16)
        except (TypeError, ValueError):
            key = None
        entry = table.get(key) if key is not None else None
        if entry:
            return {"role": "handler", "via": entry.get("route") or entry.get("name") or name,
                    "confidence": entry.get("confidence") or "medium",
                    "strategy": entry.get("strategy") or "data-table"}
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

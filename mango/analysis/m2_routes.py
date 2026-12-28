"""M2 route inventory and handler mapping evidence.

A route string xref is not a handler registration. Only a registration table
or a comparison-chain branch may produce mapping_status=found.
"""
from __future__ import annotations

import re
import struct

PREFIXES = ("/goform/", "/cgi-bin/")
_CGI_TABLE_ROUTE = re.compile(r"^/?[A-Za-z0-9_./-]+\.cgi\*?$")
_STRUCTURED_ROUTE_CACHE = {}


def is_dynamic_route(route):
    return (route.startswith("/goform/") or route.startswith("/cgi-bin/")
            or route.lower().rstrip("*").endswith(".cgi"))


class ELFImage:
    """Minimal ELF32/ELF64 loader for VA <-> file offset and pointer scans."""

    def __init__(self, path):
        with open(path, "rb") as handle:
            self.data = handle.read()
        if self.data[:4] != b"\x7fELF":
            raise ValueError("not an ELF")
        self.is64 = self.data[4] == 2
        self.endian = "<" if self.data[5] == 1 else ">"
        self.segments = []
        if self.is64:
            phoff = struct.unpack_from(self.endian + "Q", self.data, 32)[0]
            phentsize = struct.unpack_from(self.endian + "H", self.data, 54)[0]
            phnum = struct.unpack_from(self.endian + "H", self.data, 56)[0]
            for index in range(phnum):
                off = phoff + index * phentsize
                p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
                    self.endian + "IIQQQQQQ", self.data, off)
                if p_type == 1:
                    self.segments.append({"offset": p_offset, "vaddr": p_vaddr,
                                          "filesz": p_filesz, "flags": p_flags})
        else:
            phoff = struct.unpack_from(self.endian + "I", self.data, 28)[0]
            phentsize = struct.unpack_from(self.endian + "H", self.data, 42)[0]
            phnum = struct.unpack_from(self.endian + "H", self.data, 44)[0]
            for index in range(phnum):
                off = phoff + index * phentsize
                p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags, _ = struct.unpack_from(
                    self.endian + "IIIIIIII", self.data, off)
                if p_type == 1:
                    self.segments.append({"offset": p_offset, "vaddr": p_vaddr,
                                          "filesz": p_filesz, "flags": p_flags})

    def va_to_off(self, va):
        for segment in self.segments:
            if segment["vaddr"] <= va < segment["vaddr"] + segment["filesz"]:
                return segment["offset"] + (va - segment["vaddr"])
        return None

    def offset_to_va(self, offset):
        for segment in self.segments:
            if segment["offset"] <= offset < segment["offset"] + segment["filesz"]:
                return segment["vaddr"] + (offset - segment["offset"])
        return None

    def is_exec(self, va):
        for segment in self.segments:
            if segment["vaddr"] <= va < segment["vaddr"] + segment["filesz"]:
                return bool(segment["flags"] & 1)
        return False

    def read_cstring(self, va, limit=256):
        offset = self.va_to_off(va)
        if offset is None:
            return None
        end = self.data.find(b"\x00", offset, offset + limit)
        if end < 0:
            return None
        return self.data[offset:end].decode("ascii", "ignore")

    def data_words(self, include_exec=True):
        for segment in self.segments:
            if not include_exec and segment["flags"] & 1:
                continue
            end = segment["offset"] + segment["filesz"]
            for offset in range(segment["offset"], end - 7, 4):
                yield offset, struct.unpack_from(self.endian + "I", self.data, offset)[0]


def scan_registration(elf, routes, is_code=None):
    """Find (route_va, handler_va) absolute or base-relative table pairs."""
    is_code = is_code or elf.is_exec
    route_vas = {item["route"]: int(item["string_address"], 16)
                 for item in routes if item.get("string_address")}
    absolute, relative, seen = [], {}, set()
    words = list(elf.data_words())
    for route, route_va in route_vas.items():
        for offset, word in words:
            # absolute pointer table: [route_va, handler_va]
            if word == route_va and offset + 4 < len(elf.data):
                handler = struct.unpack_from(elf.endian + "I", elf.data, offset + 4)[0]
                if is_code(handler):
                    key = (route, handler)
                    if key not in seen:
                        seen.add(key)
                        absolute.append({"route": route, "handler_address": hex(handler),
                                         "method": "registration-absolute",
                                         "table_offset": hex(offset)})
            # relative pair: [name_off, handler_off], base = route_va - name_off
            base = route_va - word
            if base <= 0 or offset + 4 >= len(elf.data):
                continue
            if elf.offset_to_va(offset) != base:
                continue
            handler = base + struct.unpack_from(elf.endian + "I", elf.data, offset + 4)[0]
            if is_code(handler):
                relative.setdefault(base, []).append({
                    "route": route, "handler_address": hex(handler),
                    "method": "registration-relative", "base": hex(base),
                    "table_offset": hex(offset)})
    found = list(absolute)
    for base, items in relative.items():
        # A one-word coincidence is not a table; require at least two routes
        # relative to the same base.
        if len({item["route"] for item in items}) >= 2:
            found.extend(items)
    return found


def structured_table_mappings(ida, binary_path):
    """Recover handlers from a repeated route-record table.

    DIR-825's table has six words per row:
      [route*, content-type*, response-header*, shared-pre, handler, shared-post]
    A fixed "+4 is handler" assumption misses it.  Instead, collect every
    nearby code pointer and pick the slot whose values vary across rows; the
    shared pre/post callbacks repeat and cannot be handlers.

    The scan is deliberately conservative: it needs at least two routelike
    rows and a slot with at least two distinct function addresses covering
    60% of rows.  It returns Study-compatible mapping evidence, not a claim
    that the route is reachable without authentication.
    """
    cache_key = (str(binary_path), id(ida))
    if cache_key in _STRUCTURED_ROUTE_CACHE:
        return _STRUCTURED_ROUTE_CACHE[cache_key]
    result = []
    try:
        elf = ELFImage(binary_path)
        functions = _function_addresses(ida) if ida is not None else None
        rows = []
        slot_values = {}
        for offset, word in elf.data_words(include_exec=False):
            if offset % 4:
                continue
            route = elf.read_cstring(word)
            if not route or not _CGI_TABLE_ROUTE.fullmatch(route):
                continue
            candidates = {}
            for slot in range(1, 6):
                pos = offset + slot * 4
                if pos + 4 > len(elf.data):
                    break
                value = struct.unpack_from(elf.endian + "I", elf.data, pos)[0]
                candidate = (value in functions if functions is not None
                             else elf.is_exec(value))
                if candidate:
                    candidates[slot] = value
                    slot_values.setdefault(slot, set()).add(value)
            if len(candidates) >= 2:
                rows.append((offset, route, candidates))
        if len(rows) >= 2:
            slot = max(slot_values, key=lambda item: len(slot_values[item]))
            distinct = len(slot_values.get(slot, ()))
            if distinct >= 2 and distinct >= 0.6 * len(rows):
                seen = set()
                for offset, route, candidates in rows:
                    if slot not in candidates:
                        continue
                    address = hex(candidates[slot]).lower()
                    if (route, address) in seen:
                        continue
                    seen.add((route, address))
                    endpoint = route.rstrip("*")
                    if not endpoint.startswith("/"):
                        endpoint = "/" + endpoint
                    result.append({
                        "endpoint": endpoint,
                        "handler": None,
                        "handler_address": address,
                        "method": "m2-structured-table",
                        "mapping_status": "found",
                        "confidence": "medium",
                        "access_conditions_status": "unverified",
                        "evidence": {
                            "source": "m2_routes.structured_table",
                            "table_offset": hex(offset),
                            "handler_slot": slot,
                            "route_literal": route,
                        },
                        "gaps": [],
                    })
    except (OSError, ValueError, struct.error):
        result = []
    _STRUCTURED_ROUTE_CACHE[cache_key] = result
    return result


def collect_routes(ida, prefixes=PREFIXES):
    routes, seen = [], set()
    for prefix in prefixes:
        try:
            data = ida.execute("strings", {"query": prefix})
        except Exception:
            continue
        for item in data.get("data", []) if isinstance(data, dict) else []:
            route = item.get("string", "")
            if not route or route in seen or not is_dynamic_route(route):
                continue
            seen.add(route)
            routes.append({"route": route, "string_address": item.get("address")})
    return routes


def map_route(ida, route):
    try:
        refs = ida.execute("xrefs", {"address": route["string_address"]})
    except Exception as exc:
        return {**route, "mapping_status": "unresolved", "error": str(exc)}
    functions = []
    for ref in refs if isinstance(refs, list) else []:
        function = ref.get("function") or {}
        name = function.get("name") or ""
        if name and name not in functions:
            functions.append(name)
    status = "xref_only"
    handler = None
    if any("formdefine" in name.lower() or "websformdefine" in name.lower() for name in functions):
        status = "candidate_registration"
    return {**route, "mapping_status": status, "xref_functions": functions,
            "handler": handler,
            "gaps": [] if status == "found" else ["registration_call_not_observed"]}


def _function_addresses(ida):
    addresses = set()
    offset = 0
    while True:
        try:
            data = ida.execute("functions", {"offset": offset, "count": 100})
        except Exception:
            break
        rows = data.get("data", []) if isinstance(data, dict) else []
        for row in rows:
            try:
                addresses.add(int(row["address"], 16))
            except (KeyError, TypeError, ValueError):
                continue
        if len(rows) < 100:
            break
        offset += len(rows)
    return addresses


def build(ida, binary_path=None):
    routes = collect_routes(ida)
    mapped = {}
    if binary_path:
        functions = _function_addresses(ida)

        def is_code(address):
            return address in functions

        try:
            for item in scan_registration(ELFImage(binary_path), routes, is_code=is_code):
                mapped.setdefault(item["route"], []).append(item)
        except (OSError, ValueError, struct.error):
            mapped = {}
    out = []
    for route in routes:
        hits = mapped.get(route["route"], [])
        if hits:
            out.append({**route, "mapping_status": "found",
                        "handler_address": hits[0]["handler_address"],
                        "method": hits[0]["method"], "handler": None,
                        "gaps": []})
        else:
            out.append({**map_route(ida, route), "handler_address": None})
    return {"schema": "m2-routes/1", "routes": out,
            "mapped": sum(1 for item in out if item.get("mapping_status") == "found"),
            "total": len(routes)}

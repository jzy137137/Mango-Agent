"""M2 route inventory and handler mapping evidence.

A route string xref is not a handler registration. Only a registration table
or a comparison-chain branch may produce mapping_status=found.
"""
from __future__ import annotations

import re
import struct

PREFIXES = ("/goform/", "/cgi-bin/")


def is_dynamic_route(route):
    return route.startswith("/goform/") or route.startswith("/cgi-bin/")


class ELFImage:
    """Minimal ELF32/ELF64 loader for VA <-> file offset and pointer scans."""

    def __init__(self, path):
        self.data = open(path, "rb").read()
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

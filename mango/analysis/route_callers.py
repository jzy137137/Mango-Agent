"""Infer web endpoints from route handlers that call a target function.

Study's structured route table maps URLs to dispatcher handlers.  A handler
may then call a deeper function through a PIC GOT slot.  That caller relation
is useful when the deeper function has no registration string of its own.

The scan is deliberately conservative.  For 32-bit MIPS it walks reachable
instructions (including conditional branches), tracks ``$t9`` through GOT
loads, and reports a route only when a reachable ``jal``/``jalr``/tail-jump
targets the requested function.  For 32-bit ARM it reports direct ``BL`` and
tail-``B`` targets inside the handler's bounded address range.  In both cases
it is an endpoint hypothesis with medium confidence, not proof of HTTP
reachability.
"""
from __future__ import annotations

import struct

from mango.analysis import m2_routes


def _signed16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _read_u32(elf, va: int):
    offset = elf.va_to_off(va)
    if offset is None or offset + 4 > len(elf.data):
        return None
    return struct.unpack_from(elf.endian + "I", elf.data, offset)[0]


def _field(instruction: int, low: int, high: int) -> int:
    return (instruction >> low) & ((1 << (high - low + 1)) - 1)


def _gp_base(elf, function: int):
    """Resolve the standard PIC prologue: lui/addiu gp, then addu gp,gp,t9."""
    gp = None
    t9 = function
    pc = function
    for _ in range(16):
        instruction = _read_u32(elf, pc)
        if instruction is None:
            break
        opcode = instruction >> 26
        rs = _field(instruction, 21, 25)
        rt = _field(instruction, 16, 20)
        rd = _field(instruction, 11, 15)
        funct = instruction & 0x3f
        immediate = _signed16(instruction & 0xffff)
        if opcode == 0x0f and rt == 28:
            gp = (instruction & 0xffff) << 16
        elif opcode == 0x09 and rs == 28 and rt == 28 and gp is not None:
            gp = (gp + immediate) & 0xffffffff
        elif opcode == 0 and funct == 0x21 and rd == 28:
            if rs == 25 and rt == 28 and gp is not None:
                gp = (t9 + gp) & 0xffffffff
            elif rt == 25 and rs == 28 and gp is not None:
                gp = (gp + t9) & 0xffffffff
        if gp is not None and pc >= function + 8:
            # The addu is the last prologue instruction needed.  Returning
            # here avoids treating later instructions as gp setup.
            return gp
        pc += 4
    return gp


def _apply_t9(elf, instruction: int, gp, t9):
    """Return the t9 value after a non-control instruction."""
    opcode = instruction >> 26
    rs = _field(instruction, 21, 25)
    rt = _field(instruction, 16, 20)
    rd = _field(instruction, 11, 15)
    funct = instruction & 0x3f
    if opcode == 0x23 and rt == 25 and rs == 28 and gp is not None:
        address = (gp + _signed16(instruction & 0xffff)) & 0xffffffff
        return _read_u32(elf, address)
    if opcode == 0:
        if funct in (0x00, 0x02, 0x03, 0x04, 0x06, 0x07,
                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                     0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
                     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
                     0x2a, 0x2b) and rd == 25:
            return None
        return t9
    if opcode in (0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                  0x0f, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e):
        if rt == 25:
            return None
    return t9


def _branch_decision(instruction: int):
    """Classify control transfers, returning a small shape dictionary."""
    opcode = instruction >> 26
    rs = _field(instruction, 21, 25)
    rt = _field(instruction, 16, 20)
    funct = instruction & 0x3f
    if opcode == 0 and funct == 0x08:
        return {"kind": "jr", "rs": rs, "conditional": False,
                "jump": None, "call_rs": None}
    if opcode == 0 and funct == 0x09:
        return {"kind": "jalr", "rs": rs, "conditional": False,
                "jump": None, "call_rs": rs}
    if opcode == 0x02:
        return {"kind": "j", "conditional": False, "target26": instruction & 0x3ffffff,
                "call_rs": None}
    if opcode == 0x03:
        return {"kind": "jal", "conditional": False, "target26": instruction & 0x3ffffff,
                "call_rs": None, "direct_call": True}
    if opcode in (0x01, 0x04, 0x05, 0x06, 0x07, 0x14, 0x15, 0x16, 0x17):
        return {"kind": "branch", "conditional": True,
                "offset": _signed16(instruction & 0xffff),
                "regimm": opcode == 0x01, "rt": rt, "rs": rs,
                "call_rs": None}
    return None


def _arm_calls(elf, function: int, limit: int):
    """Return reachable direct ARM ``BL``/``B`` edges ``(site, destination)``.

    Only control flow reachable from the handler is followed.  Calls do not
    descend into their callees, returns end the current path, and conditional
    branches explore both paths.  This avoids attributing a nearby helper's
    calls to the handler merely because it sits in the same address range.
    """
    edges = []
    pending = [function & ~3]
    seen = set()
    while pending and len(seen) < 8192:
        pc = pending.pop()
        while 0 <= pc < limit and pc not in seen and len(seen) < 8192:
            seen.add(pc)
            instruction = _read_u32(elf, pc)
            if instruction is None:
                break
            condition = instruction >> 28
            top = (instruction >> 24) & 0xF
            if condition == 0xF:
                # Unconditional BLX immediate is a call; it returns to pc+4.
                if top in (0xA, 0xB):
                    pc += 4
                    continue
                break
            if top in (0xA, 0xB):
                immediate = instruction & 0xFFFFFF
                if immediate & 0x800000:
                    immediate -= 0x1000000
                destination = (pc + 8 + (immediate << 2)) & 0xFFFFFFFF
                edges.append((pc, destination))
                if top == 0xA:                                # B
                    if condition == 0xE:
                        if function <= destination < limit and destination not in seen:
                            pending.append(destination)
                        break
                    if function <= destination < limit and destination not in seen:
                        pending.append(destination)
                    pc += 4
                    continue
                pc += 4                                       # BL returns
                continue
            # BX/BLX register.
            if (instruction & 0x0FFFFFF0) == 0x012FFF30:      # BLX Rm: indirect call
                pc += 4
                continue
            if (instruction & 0x0FFFFFF0) == 0x012FFF10:      # BX Rm: indirect jump/return
                break
            if top in (0xE8, 0xE9) and (instruction & 0x8000):
                break                                         # LDM/STM writing PC
            register = (instruction >> 12) & 0xF
            if top in (0xE4, 0xE5) and register == 15:
                break                                         # LDR PC, ...
            if top == 0xE1 and register == 15:
                break                                         # MOV/data-processing to PC
            pc += 4
    return sorted(set(edges))


def _arm_call_sites(elf, function: int, target: int, limit: int):
    """Return direct ARM ``BL``/``B`` sites reachable from the handler entry."""
    # A Thumb target has bit 0 set; this scanner only decodes ARM state.
    if target & 1:
        return []
    return [site for site, destination in _arm_calls(elf, function, limit)
            if destination == target]


def _next_function_start(bounds, address: int, limit: int) -> int:
    import bisect
    index = bisect.bisect_right(bounds, address)
    upper = bounds[index] if index < len(bounds) else address + limit
    return min(upper, address + limit)


def _arm_calling_routes(elf, mappings, target: int, function, limit: int,
                        bounds, max_depth: int):
    """Bounded ARM call-graph search from each route handler to ``target``."""
    starts = set(bounds)
    cache = {}

    def calls(address):
        if address not in cache:
            cache[address] = _arm_calls(
                elf, address, _next_function_start(bounds, address, limit))
        return cache[address]

    results = []
    for mapping in mappings:
        try:
            handler = int(str(mapping.get("handler_address")), 16)
        except (TypeError, ValueError):
            continue
        queue = [(handler, [handler], [])]
        visited = {handler}
        found = None
        while queue and found is None:
            address, path_functions, path_sites = queue.pop(0)
            depth = len(path_sites)
            if depth >= max_depth:
                continue
            for site, destination in calls(address):
                next_sites = path_sites + [site]
                if destination == target:
                    found = (path_functions + [destination], next_sites)
                    break
                if (len(next_sites) < max_depth and destination in starts
                        and destination not in visited):
                    visited.add(destination)
                    queue.append((destination,
                                  path_functions + [destination],
                                  next_sites))
        if found is None:
            continue
        path_functions, path_sites = found
        results.append({
            "endpoint": mapping["endpoint"],
            "handler": function,
            "handler_address": hex(target),
            "method": "m2-structured-table-caller",
            "mapping_status": "found",
            "confidence": "medium",
            "access_conditions_status": "unverified",
            "evidence": {
                "source": "route_callers.calling_routes",
                "route_handler_address": mapping.get("handler_address"),
                "call_sites": [hex(site) for site in path_sites],
                "call_path": [hex(address) for address in path_functions],
                "hop_count": len(path_sites),
                "route_table_offset": (mapping.get("evidence") or {}).get(
                    "table_offset"),
                "relation": "route-handler-reaches-target",
            },
            "gaps": [
                "handler 调用关系成立，但 HTTP 路由到该 helper 的请求字段/分支条件尚未验证",
                "访问控制条件尚未核实",
            ],
        })
    return results


def calling_sites(elf, function: int, target: int, limit: int):
    """Return reachable call-site addresses within one function."""
    if not elf.endian or elf.data[4] != 1 or elf.data[5] not in (1, 2):
        return []
    machine = struct.unpack_from(elf.endian + "H", elf.data, 18)[0]
    if machine == 40:                                        # EM_ARM
        return _arm_call_sites(elf, function, target, limit)
    if machine != 8:                                         # EM_MIPS
        return []
    gp = _gp_base(elf, function)
    # (pc, t9).  Constant register values other than t9/gp are irrelevant
    # for asking whether a GOT-loaded function pointer is called.
    pending = [(function, function)]
    seen = set()
    sites = []
    while pending and len(seen) < 8192:
        pc, t9 = pending.pop()
        while 0 <= pc < limit and (pc, t9) not in seen and len(seen) < 8192:
            seen.add((pc, t9))
            instruction = _read_u32(elf, pc)
            if instruction is None:
                break
            control = _branch_decision(instruction)
            if control is None:
                t9 = _apply_t9(elf, instruction, gp, t9)
                pc += 4
                continue
            delay_slot = _read_u32(elf, pc + 4)
            after_t9 = t9
            if delay_slot is not None:
                after_t9 = _apply_t9(elf, delay_slot, gp, t9)
            after = pc + 8
            kind = control["kind"]
            if kind == "jalr":
                if control.get("call_rs") == 25 and t9 == target:
                    sites.append(pc)
                pc = after
                t9 = after_t9
                continue
            if kind == "jr":
                register = control.get("rs")
                if register == 25 and t9 == target:
                    sites.append(pc)
                if register == 31:
                    break
                break
            if kind in ("j", "jal"):
                jump = ((pc + 4) & 0xf0000000) | (control.get("target26", 0) << 2)
                if kind == "jal" and jump == target:
                    sites.append(pc)
                if kind == "jal":
                    # Calls return to the instruction after the delay slot.
                    pc = after
                    t9 = after_t9
                    continue
                if function <= jump < limit:
                    pending.append((jump, after_t9))
                break
            if kind == "branch":
                if control.get("regimm") and control.get("rt") in (17, 18):
                    jump = (pc + 4 + (control["offset"] << 2)) & 0xffffffff
                    if jump == target:
                        sites.append(pc)
                pending.append((after, after_t9))
                jump = (pc + 4 + (control["offset"] << 2)) & 0xffffffff
                if function <= jump < limit:
                    pending.append((jump, after_t9))
                break
            break
    return sorted(set(sites))


def calling_routes(binary_path: str, target_address: str, function: str | None = None,
                   limit: int = 0x10000, function_starts=None,
                   max_depth: int = 3) -> list[dict]:
    """Return structured route mappings whose handler reaches ``target_address``.

    ``function_starts`` is an optional collection of known function entry
    addresses.  When supplied, each handler's scan stops at the next function
    entry, which keeps a trailing noreturn call from falling through into an
    unrelated function.
    """
    try:
        target = int(str(target_address), 16)
    except (TypeError, ValueError):
        return []
    mappings = m2_routes.structured_table_mappings(None, binary_path)
    if not mappings:
        return []
    elf = m2_routes.ELFImage(binary_path)
    handlers = sorted({
        int(str(item.get("handler_address")), 16)
        for item in mappings
        if str(item.get("handler_address") or "").lower().startswith("0x")
    })
    bounds = None
    if function_starts:
        try:
            bounds = sorted(int(str(item), 0) if isinstance(item, str) else int(item)
                            for item in function_starts)
        except (TypeError, ValueError):
            bounds = None
    if bounds and len(elf.data) >= 20:
        machine = struct.unpack_from(elf.endian + "H", elf.data, 18)[0]
        if machine == 40:                                     # EM_ARM
            return _arm_calling_routes(elf, mappings, target, function,
                                       limit, bounds, max_depth)
    result = []
    for mapping in mappings:
        try:
            handler = int(str(mapping.get("handler_address")), 16)
        except (TypeError, ValueError):
            continue
        known = bounds if bounds else handlers
        bounded = [item for item in known if item > handler]
        # A linear scan can otherwise drift into the next dispatcher
        # function and attribute its calls to this route.
        upper = min(bounded[0] if bounded else handler + limit, 0xffffffff)
        sites = calling_sites(elf, handler, target, upper)
        if not sites:
            continue
        result.append({
            "endpoint": mapping["endpoint"],
            "handler": function,
            "handler_address": hex(target),
            "method": "m2-structured-table-caller",
            "mapping_status": "found",
            "confidence": "medium",
            "access_conditions_status": "unverified",
            "evidence": {
                "source": "route_callers.calling_routes",
                "route_handler_address": mapping.get("handler_address"),
                "call_sites": [hex(site) for site in sites],
                "route_table_offset": (mapping.get("evidence") or {}).get(
                    "table_offset"),
                "relation": "route-handler-calls-target",
            },
            "gaps": [
                "handler 调用关系成立，但 HTTP 路由到该 helper 的请求字段/分支条件尚未验证",
                "访问控制条件尚未核实",
            ],
        })
    return result


__all__ = ["calling_routes", "calling_sites"]

"""Infer web endpoints from route handlers that call a target function.

Study's structured route table maps URLs to dispatcher handlers.  A handler
may then call a deeper function through a PIC GOT slot.  That caller relation
is useful when the deeper function has no registration string of its own.

The scan is deliberately conservative and currently handles 32-bit MIPS:
it walks reachable instructions (including conditional branches), tracks
``$t9`` through GOT loads, and reports a route only when a reachable
``jal``/``jalr``/tail-jump targets the requested function.  It is an endpoint
hypothesis with medium confidence, not proof of HTTP reachability.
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


def calling_sites(elf, function: int, target: int, limit: int):
    """Return reachable call-site addresses within one function."""
    if not elf.endian or elf.data[4] != 1 or elf.data[5] not in (1, 2):
        return []
    machine = struct.unpack_from(elf.endian + "H", elf.data, 18)[0]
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
                   limit: int = 0x10000) -> list[dict]:
    """Return structured route mappings whose handler reaches ``target_address``."""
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
    result = []
    for mapping in mappings:
        try:
            handler = int(str(mapping.get("handler_address")), 16)
        except (TypeError, ValueError):
            continue
        bounded = [item for item in handlers if item > handler]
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

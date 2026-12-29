"""Harvest sibling form-field names from a caller handler's literals.

A helper chain often points at the handler that supplied its request value
(``source.location``).  That caller may read additional fields (for example a
loop count) through ``websGetVar`` before calling the helper.  The study report
does not keep those sibling reads, so for MIPS32 ELF callers we decode the
function once and collect the identifier literals loaded into ``$a1`` from the
PIC string base.  This is static evidence: no guessed field names and no
firmware-specific special cases.  When capstone or a supported ELF is absent
the function returns an empty list and callers behave as before.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

_FIELD_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{1,31}$")
_SENSITIVE = re.compile(
    r"(pass|pwd|token|csrf|session|auth|captcha|nonce|secret)", re.I)


def _is_field(name: str) -> bool:
    return bool(_FIELD_NAME.fullmatch(name or "")
                and not _SENSITIVE.search(name))


def caller_field_names(literals, primary: str = "", limit: int = 8) -> list[str]:
    """Filter decoded caller literals down to safe companion field names."""
    excluded = {str(primary or "").lower()}
    result = []
    for value in literals:
        name = str(value or "")
        low = name.lower()
        if low in excluded or not _is_field(name):
            continue
        if low in {item.lower() for item in result}:
            continue
        result.append(name)
        if len(result) >= max(0, int(limit)):
            break
    return result


class _ElfSegments:
    def __init__(self, data: bytes):
        self.data = data
        self.segments = []
        if data[:4] != b"\x7fELF" or len(data) < 52:
            return
        if data[4] != 1:                       # only ELF32 for MIPS32
            return
        endian = "<" if data[5] == 1 else ">" if data[5] == 2 else None
        if endian is None:
            return
        machine = struct.unpack_from(endian + "H", data, 18)[0]
        if machine != 8:                       # EM_MIPS
            return
        self.endian = endian
        self.mips = True
        phoff = struct.unpack_from(endian + "I", data, 28)[0]
        phentsize = struct.unpack_from(endian + "H", data, 42)[0]
        phnum = struct.unpack_from(endian + "H", data, 44)[0]
        for index in range(phnum):
            offset = phoff + index * phentsize
            if offset + 24 > len(data):
                break
            p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz = (
                struct.unpack_from(endian + "IIIIII", data, offset))
            if p_type == 1 and p_filesz:
                self.segments.append((p_vaddr, p_filesz, p_offset))

    def offset(self, address: int):
        for vaddr, size, offset in self.segments:
            if vaddr <= address < vaddr + size:
                return offset + (address - vaddr)
        return None

    def word(self, address: int):
        offset = self.offset(address)
        if offset is None or offset + 4 > len(self.data):
            return None
        return struct.unpack_from(self.endian + "I", self.data, offset)[0]

    def cstring(self, address: int, max_len: int = 64):
        offset = self.offset(address)
        if offset is None:
            return None
        raw = self.data[offset:offset + max_len].split(b"\x00", 1)[0]
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not text or any(ord(char) < 32 or ord(char) > 126 for char in text):
            return None
        return text


def _int(text: str):
    try:
        return int(text, 0)
    except (TypeError, ValueError):
        return None


def _mips_gp(insns, function_address: int):
    hi = None
    lo = None
    has_t9 = False
    for insn in insns[:8]:
        ops = insn.op_str
        if insn.mnemonic == "lui" and ops.startswith("$gp,"):
            hi = _int(ops.split(",", 1)[1].strip())
        elif insn.mnemonic == "addiu" and ops.startswith("$gp, $gp,"):
            lo = _int(ops.split(",", 2)[2].strip())
        elif insn.mnemonic == "addu" and "$gp" in ops and "$t9" in ops:
            has_t9 = True
        if hi is not None and lo is not None and has_t9:
            break
    if hi is None or lo is None or not has_t9:
        return None
    return ((hi & 0xFFFF) << 16) + (lo if lo < 0x8000 else lo - 0x10000) + function_address


def extract_caller_fields(binary, function_address,
                          primary: str = "", limit: int = 8) -> list[str]:
    """Return safe companion field names read by ``function_address``.

    The implementation supports MIPS32 little/big-endian ELF via capstone and
    stops at the function's first ``jr $ra``.  Anything else is a no-op.
    """
    try:
        from capstone import (Cs, CS_ARCH_MIPS, CS_MODE_MIPS32,
                              CS_MODE_LITTLE_ENDIAN, CS_MODE_BIG_ENDIAN)
    except ImportError:
        return []
    try:
        address = int(str(function_address), 0)
    except (TypeError, ValueError):
        return []
    try:
        data = Path(binary).read_bytes()
    except OSError:
        return []
    elf = _ElfSegments(data)
    if not getattr(elf, "mips", False):
        return []
    start = elf.offset(address)
    if start is None:
        return []
    mode = CS_MODE_MIPS32 | (CS_MODE_LITTLE_ENDIAN if elf.endian == "<"
                             else CS_MODE_BIG_ENDIAN)
    md = Cs(CS_ARCH_MIPS, mode)
    tail = data[start:start + 16384]
    insns = []
    for insn in md.disasm(tail, address):
        insns.append(insn)
        if insn.mnemonic == "jr" and insn.op_str.strip() == "$ra":
            break
    if not insns:
        return []
    gp = _mips_gp(insns, address)
    v0_base = None
    literals, stopped = [], False
    for index, insn in enumerate(insns):
        if stopped:
            break
        mnemonic, ops = insn.mnemonic, insn.op_str
        if mnemonic == "lw" and re.fullmatch(
                r"\$v0, -?0x[0-9a-fA-F]+\(\$gp\)", ops) and gp is not None:
            offset = _int(re.search(r"-?0x[0-9a-fA-F]+", ops).group(0))
            v0_base = elf.word(gp + offset) if offset is not None else None
        elif mnemonic == "lui" and ops.startswith("$v0,"):
            imm = _int(ops.split(",", 1)[1].strip())
            v0_base = ((imm & 0xFFFF) << 16) if imm is not None else None
        elif (mnemonic == "addiu" and v0_base is not None
              and re.fullmatch(r"\$a1, \$v0, -?0x[0-9a-fA-F]+", ops)):
            offset = _int(re.search(r"-?0x[0-9a-fA-F]+", ops).group(0))
            if offset is not None:
                text = elf.cstring((v0_base + offset) & 0xFFFFFFFF)
                if text:
                    literals.append(text)
        elif ops.startswith("$v0,"):
            v0_base = None
        if mnemonic == "jr" and ops.strip() == "$ra":
            stopped = True
    return caller_field_names(literals, primary=primary, limit=limit)

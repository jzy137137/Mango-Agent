"""Rootfs-internal ELF interpreter/library dependency audit.

The Firmwell init probe can report ``missing_loader`` / ``missing_library``
blockers, but previously it had no dependency-aware replay step.  This module
parses ELF headers and dynamic tables without external tools, walks the
interpreter/DT_NEEDED closure inside one rootfs, and can propose a symlink
when a required library exists elsewhere in the same rootfs but is invisible
to the target's default loader search path.

It is a deterministic user-space resolution only.  It never copies a host
library of a different architecture and never invents a missing library.
"""
from __future__ import annotations

import struct
from collections import defaultdict
from pathlib import Path, PurePosixPath

SCHEMA = "mango-elf-dependencies/1"
COMMON_LIB_DIRS = (
    "/lib", "/usr/lib", "/lib32", "/usr/lib32",
    "/lib64", "/usr/lib64", "/usr/local/lib",
    "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu",
    "/lib/arm-linux-gnueabihf", "/usr/lib/arm-linux-gnueabihf",
    "/lib/arm-linux-gnueabi", "/usr/lib/arm-linux-gnueabi",
    "/lib/mips-linux-gnu", "/usr/lib/mips-linux-gnu",
    "/lib/mipsel-linux-gnu", "/usr/lib/mipsel-linux-gnu",
    "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
)
_ARCH = {
    3: "i386", 8: "mips", 20: "powerpc", 21: "ppc64", 22: "s390",
    40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv",
}


def _resolve_in_rootfs(root: Path, path: str) -> Path | None:
    try:
        from mango.dynamic.adapter_executor import resolve_in_rootfs
        return resolve_in_rootfs(root, path)
    except Exception:                                      # noqa: BLE001
        return None


def inspect_elf(path) -> dict:
    """Parse ELF class/endianness, interpreter and DT_NEEDED entries."""
    source = Path(path)
    try:
        raw = source.read_bytes()
    except OSError as exc:
        return {"ok": False, "path": str(source),
                "error": f"{type(exc).__name__}: {exc}"}
    try:
        return _inspect_elf_bytes(raw, str(source))
    except (ValueError, struct.error) as exc:
        return {"ok": False, "path": str(source), "error": str(exc)}


def _inspect_elf_bytes(raw: bytes, path: str) -> dict:
    if len(raw) < 16 or raw[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    elf_class = raw[4]
    elf_data = raw[5]
    if elf_class == 1:
        bits = 32
        header_format = "HHIIIIIHHHHHH"
        header_size = 52
    elif elf_class == 2:
        bits = 64
        header_format = "HHIQQQIHHHHHH"
        header_size = 64
    else:
        raise ValueError("unsupported ELF class")
    if elf_data == 1:
        endian = "<"
        endian_name = "little"
    elif elf_data == 2:
        endian = ">"
        endian_name = "big"
    else:
        raise ValueError("unsupported ELF data encoding")
    if len(raw) < header_size:
        raise ValueError("truncated ELF header")
    fields = struct.unpack_from(endian + header_format, raw, 16)
    e_machine = int(fields[1])
    e_phoff = int(fields[4])
    e_phentsize = int(fields[8])
    e_phnum = int(fields[9])
    if e_phentsize <= 0 or e_phnum <= 0:
        raise ValueError("ELF has no program headers")
    segments = []
    interpreter = ""
    dynamic_offset = None
    dynamic_size = 0
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        if offset + e_phentsize > len(raw):
            break
        if bits == 32:
            (p_type, p_offset, p_vaddr, _p_paddr, p_filesz,
             p_memsz, p_flags, _p_align) = struct.unpack_from(
                endian + "IIIIIIII", raw, offset)
        else:
            (p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz,
             p_memsz, _p_align) = struct.unpack_from(
                endian + "IIQQQQQQ", raw, offset)
        if p_type == 1:
            segments.append((int(p_vaddr), int(p_offset), int(p_filesz)))
        elif p_type == 3:
            value = raw[int(p_offset):int(p_offset) + int(p_filesz)]
            interpreter = value.split(b"\x00", 1)[0].decode(
                "latin-1", "replace")
        elif p_type == 2:
            dynamic_offset = int(p_offset)
            dynamic_size = int(p_filesz)
    needed_offsets: list[int] = []
    strtab_address = None
    strtab_size = 0
    if dynamic_offset is not None:
        entry_size = 8 if bits == 32 else 16
        end = min(len(raw), dynamic_offset + dynamic_size)
        position = dynamic_offset
        while position + entry_size <= end:
            if bits == 32:
                tag, value = struct.unpack_from(endian + "iI", raw, position)
            else:
                tag, value = struct.unpack_from(endian + "qQ", raw, position)
            position += entry_size
            tag = int(tag)
            if tag == 0:
                break
            if tag == 1:
                needed_offsets.append(int(value))
            elif tag == 5:
                strtab_address = int(value)
            elif tag == 10:
                strtab_size = int(value)
    needed: list[str] = []
    if needed_offsets:
        if strtab_address is None:
            raise ValueError("ELF has DT_NEEDED but no DT_STRTAB")
        strtab_offset = None
        strtab_available = 0
        for vaddr, file_offset, file_size in segments:
            if vaddr <= strtab_address < vaddr + file_size:
                strtab_offset = file_offset + (strtab_address - vaddr)
                strtab_available = file_size - (strtab_address - vaddr)
                break
        if strtab_offset is None:
            raise ValueError("ELF DT_STRTAB is not in a PT_LOAD segment")
        size = strtab_size if strtab_size > 0 else strtab_available
        strtab = raw[strtab_offset:strtab_offset + size]
        for offset in needed_offsets:
            if offset < 0 or offset >= len(strtab):
                continue
            value = strtab[offset:].split(b"\x00", 1)[0].decode(
                "latin-1", "replace")
            if value and value not in needed:
                needed.append(value)
    return {
        "ok": True, "path": path, "bits": bits,
        "endian": endian_name, "machine": e_machine,
        "arch": _ARCH.get(e_machine, str(e_machine)),
        "interpreter": interpreter, "needed": needed, "error": "",
    }


def _library_index(root: Path) -> dict[str, list[str]]:
    index: dict[str, list[str]] = defaultdict(list)
    for path in root.rglob("*"):
        try:
            relative = path.relative_to(root)
        except ValueError:
            continue
        if relative.parts and relative.parts[0] in ("proc", "sys", "dev"):
            continue
        name = path.name
        if not name.startswith(("lib", "ld-", "ld.")):
            continue
        if ".so" not in name:
            continue
        if not (path.is_file() or path.is_symlink()):
            continue
        index[name].append("/" + relative.as_posix())
    for values in index.values():
        values.sort(key=lambda item: (len(item), item))
    return index


def _standard_paths(root: Path, name: str) -> list[str]:
    found: list[str] = []
    for directory in COMMON_LIB_DIRS:
        candidate = str(PurePosixPath(directory) / name)
        resolved = _resolve_in_rootfs(root, candidate)
        if resolved is not None and resolved.is_file():
            found.append(candidate)
    return found


def _alternative_paths(root: Path, index: dict[str, list[str]],
                       name: str) -> list[str]:
    found: list[str] = []
    for candidate in index.get(name, []):
        if candidate in found:
            continue
        resolved = _resolve_in_rootfs(root, candidate)
        if resolved is not None and resolved.is_file():
            found.append(candidate)
    return found


def _candidate_paths(root: Path, index: dict[str, list[str]],
                     name: str, *, explicit: str | None = None) -> list[str]:
    found: list[str] = []
    if explicit:
        resolved = _resolve_in_rootfs(root, explicit)
        if resolved is not None and resolved.is_file():
            found.append(explicit)
    for candidate in _standard_paths(root, name) + _alternative_paths(
            root, index, name):
        if candidate not in found:
            found.append(candidate)
    return found


def audit_rootfs(rootfs, targets, *, max_nodes: int = 500) -> dict:
    """Walk the interpreter/DT_NEEDED closure for targets inside one rootfs."""
    root = Path(rootfs)
    index = _library_index(root)
    queue: list[tuple[str, str]] = []
    for target in targets or []:
        normalized = "/" + str(target).lstrip("/")
        queue.append((normalized, "target"))
    visited: set[str] = set()
    inspected: list[dict] = []
    missing: list[dict] = []
    unresolved_targets: list[dict] = []
    while queue and len(visited) < max_nodes:
        path, needed_by = queue.pop(0)
        if path in visited:
            continue
        host = _resolve_in_rootfs(root, path)
        if host is None or not host.is_file():
            if needed_by == "target":
                unresolved_targets.append({
                    "path": path, "reason": "file not found in rootfs"})
            continue
        info = inspect_elf(host)
        if not info.get("ok"):
            if needed_by == "target":
                unresolved_targets.append({
                    "path": path, "reason": info.get("error") or "not ELF"})
            continue
        visited.add(path)
        inspected.append({
            "path": path, "bits": info["bits"], "endian": info["endian"],
            "arch": info["arch"], "interpreter": info["interpreter"],
            "needed": info["needed"],
        })
        interpreter = str(info.get("interpreter") or "")
        if interpreter:
            expected = _resolve_in_rootfs(root, interpreter)
            if expected is not None and expected.is_file():
                queue.append((interpreter, path))
            else:
                alternatives = _alternative_paths(
                    root, index, PurePosixPath(interpreter).name)
                if alternatives:
                    queue.append((alternatives[0], path))
                missing.append({
                    "kind": "interpreter",
                    "name": PurePosixPath(interpreter).name,
                    "expected": interpreter,
                    "alternatives": alternatives,
                    "needed_by": path,
                })
        for soname in info.get("needed") or []:
            standard = _standard_paths(root, soname)
            if standard:
                queue.append((standard[0], path))
            else:
                alternatives = _alternative_paths(root, index, soname)
                if alternatives:
                    queue.append((alternatives[0], path))
                missing.append({
                    "kind": "needed", "name": soname,
                    "expected": "/lib/" + soname,
                    "alternatives": alternatives,
                    "needed_by": path,
                })
    return {
        "schema": SCHEMA, "rootfs": str(root),
        "targets": ["/" + str(item).lstrip("/") for item in targets or []],
        "inspected": inspected, "missing": missing,
        "unresolved_targets": unresolved_targets,
        "truncated": bool(queue) and len(visited) >= max_nodes,
    }


def missing_dependency_steps(rootfs, paths, *, limit: int = 8) -> list[dict]:
    """Return safe rootfs-internal symlink steps for missing absolute paths."""
    root = Path(rootfs)
    index = _library_index(root)
    steps: list[dict] = []
    seen: set[str] = set()
    for raw_path in paths or []:
        path = "/" + str(raw_path).lstrip("/")
        if path in seen:
            continue
        seen.add(path)
        if _resolve_in_rootfs(root, path) is not None:
            resolved = _resolve_in_rootfs(root, path)
            if resolved is not None and resolved.exists():
                continue
        name = PurePosixPath(path).name
        candidates = _candidate_paths(root, index, name, explicit=path)
        if not candidates:
            continue
        target = candidates[0]
        if target == path:
            continue
        steps.append({
            "kind": "symlink",
            "args": {"link": path, "target": target},
        })
        if len(steps) >= max(1, int(limit)):
            break
    return steps


__all__ = [
    "SCHEMA", "COMMON_LIB_DIRS", "inspect_elf", "audit_rootfs",
    "missing_dependency_steps",
]

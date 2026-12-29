"""Preflight checks for an unpacked firmware rootfs.

The goal is to catch staging damage before the runtime repair loop sees it:
zero-byte libraries/executables, missing execute bits, and broken or escaping
symlinks.  Findings are observations about the unpacked tree, not a security
verdict about the firmware.
"""
from __future__ import annotations

import os
import posixpath
import time
from pathlib import Path

SCHEMA = "mango-rootfs-preflight/1"
SKIP_TOP_LEVEL = {"proc", "sys", "dev"}
EXEC_DIRS = {
    "bin", "sbin", "usr/bin", "usr/sbin", "usr/libexec",
    "etc/init.d", "etc/rc.d",
}


def _posix_rel(rel_dir: str, name: str) -> str:
    return f"{rel_dir}/{name}" if rel_dir else name


def _is_executable_path(rel: str) -> bool:
    parts = rel.split("/")
    for index in range(1, len(parts)):
        if "/".join(parts[:index]) in EXEC_DIRS:
            return True
    return False


def _is_library_name(name: str) -> bool:
    return name.startswith("lib") and ".so" in name


def _elf_type(data: bytes):
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    if data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    order = "little" if data[5] == 1 else "big"
    return int.from_bytes(data[16:18], order)


def check_rootfs(rootfs, *, max_entries: int = 100000,
                 max_findings: int = 200) -> dict:
    started = time.monotonic()
    root = Path(str(rootfs))
    mode_check_supported = os.name != "nt" and hasattr(os, "lstat")
    findings: list[dict] = []
    counts = {"error": 0, "warning": 0}
    stats = {"entries": 0, "files": 0, "directories": 0, "symlinks": 0}
    truncated = False

    def add(kind: str, severity: str, path: str, detail: str) -> None:
        counts[severity] = counts.get(severity, 0) + 1
        if len(findings) < max_findings:
            findings.append({"kind": kind, "severity": severity,
                             "path": path, "detail": detail})

    report = {
        "schema": SCHEMA,
        "rootfs": str(root),
        "status": "ok",
        "summary": stats,
        "findings": findings,
        "truncated": truncated,
        "checks_supported": {
            "zero_byte": True,
            "symlinks": True,
            "execute_bits": mode_check_supported,
            "elf_header": True,
        },
        "elapsed_s": 0.0,
    }
    if not root.is_dir():
        add("missing_rootfs", "error", "", "rootfs directory does not exist")
        report["summary"] = {**stats, **counts}
        report["status"] = "error"
        report["elapsed_s"] = round(time.monotonic() - started, 3)
        return report

    for required in ("etc",):
        if not (root / required).exists():
            add("missing_standard_path", "warning", required,
                "expected rootfs directory is missing")
    if not any((root / name).exists() for name in
               ("bin", "sbin", "usr/bin", "usr/sbin")):
        add("missing_executable_tree", "warning", "",
            "no bin/sbin/usr/bin/usr/sbin directory was found")

    stack = [(root, "")]
    while stack and not truncated:
        directory, rel_dir = stack.pop()
        try:
            iterator = os.scandir(directory)
        except OSError as exc:
            add("unreadable_directory", "warning", rel_dir,
                f"{type(exc).__name__}: {exc}")
            continue
        with iterator:
            for entry in iterator:
                stats["entries"] += 1
                if stats["entries"] > max_entries:
                    truncated = True
                    break
                rel = _posix_rel(rel_dir, entry.name)
                try:
                    if entry.is_symlink():
                        stats["symlinks"] += 1
                        raw = os.readlink(entry.path).replace("\\", "/")
                        if raw.startswith("/"):
                            target_rel = posixpath.normpath(raw.lstrip("/"))
                        else:
                            target_rel = posixpath.normpath(
                                posixpath.join(posixpath.dirname(rel), raw))
                        if target_rel == ".." or target_rel.startswith("../"):
                            add("symlink_escapes_root", "warning", rel,
                                f"link target leaves the rootfs: {raw}")
                        elif not os.path.lexists(root / target_rel):
                            add("broken_symlink", "warning", rel,
                                f"target is absent from this rootfs: {raw}")
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stats["directories"] += 1
                        if not rel_dir and entry.name in SKIP_TOP_LEVEL:
                            continue
                        stack.append((Path(entry.path), rel))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    stats["files"] += 1
                    stat = entry.stat(follow_symlinks=False)
                    candidate = _is_executable_path(rel)
                    if stat.st_size == 0:
                        if _is_library_name(entry.name):
                            add("zero_byte_library", "error", rel,
                                "shared library is zero bytes")
                        elif candidate:
                            add("zero_byte_executable", "error", rel,
                                "executable candidate is zero bytes")
                        elif entry.name.endswith(".ko"):
                            add("zero_byte_kernel_module", "error", rel,
                                "kernel module is zero bytes")
                        continue
                    if not candidate:
                        continue
                    with open(entry.path, "rb") as stream:
                        head = stream.read(20)
                    kind = _elf_type(head) or (2 if head[:2] == b"#!" else None)
                    if kind is None:
                        continue
                    if mode_check_supported and not (stat.st_mode & 0o111):
                        add("missing_execute_bit", "warning", rel,
                            "ELF/shebang executable has no execute bit")
                except OSError as exc:
                    add("unreadable_path", "warning", rel,
                        f"{type(exc).__name__}: {exc}")

    report["truncated"] = truncated
    if truncated:
        add("scan_truncated", "warning", "",
            f"scan stopped after {max_entries} entries")
    report["summary"] = {**stats, **counts, "findings_total":
                         counts.get("error", 0) + counts.get("warning", 0)}
    if counts.get("error"):
        report["status"] = "error"
    elif counts.get("warning"):
        report["status"] = "warnings"
    report["elapsed_s"] = round(time.monotonic() - started, 3)
    return report

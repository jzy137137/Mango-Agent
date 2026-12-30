import struct
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import elf_dependencies as deps


def _make_elf(*, bits=32, endian="<", interpreter="/lib/ld.so.1",
              needed=("libc.so.6",), machine=None, rpath=None, runpath=None):
    header_size = 52 if bits == 32 else 64
    phentsize = 32 if bits == 32 else 56
    phnum = 3
    data_offset = header_size + phnum * phentsize
    interpreter_bytes = (interpreter + "\x00").encode("ascii")
    interpreter_offset = data_offset
    strtab = bytearray(b"\x00")
    needed_offsets = []
    for name in needed:
        needed_offsets.append(len(strtab))
        strtab.extend(name.encode("ascii") + b"\x00")
    rpath_offset = None
    if rpath:
        rpath_offset = len(strtab)
        value = ":".join(rpath) if not isinstance(rpath, str) else rpath
        strtab.extend(value.encode("ascii") + b"\x00")
    runpath_offset = None
    if runpath:
        runpath_offset = len(strtab)
        value = ":".join(runpath) if not isinstance(runpath, str) else runpath
        strtab.extend(value.encode("ascii") + b"\x00")
    strtab_offset = interpreter_offset + len(interpreter_bytes)
    dynamic_offset = strtab_offset + len(strtab)
    base = 0x1000
    entries = [(1, offset) for offset in needed_offsets]
    if rpath_offset is not None:
        entries.append((15, rpath_offset))
    if runpath_offset is not None:
        entries.append((29, runpath_offset))
    entries.extend([(5, base + strtab_offset), (10, len(strtab)), (0, 0)])
    if bits == 32:
        dynamic = b"".join(
            struct.pack(endian + "iI", tag, value)
            for tag, value in entries)
        machine = 40 if machine is None else machine
        program_format = "IIIIIIII"
    else:
        dynamic = b"".join(
            struct.pack(endian + "qQ", tag, value)
            for tag, value in entries)
        machine = 183 if machine is None else machine
        program_format = "IIQQQQQQ"
    total = dynamic_offset + len(dynamic)
    ident = bytearray(b"\x7fELF" + bytes([
        1 if bits == 32 else 2, 1 if endian == "<" else 2, 1]) + b"\x00" * 9)
    if bits == 32:
        header = struct.pack(
            endian + "HHIIIIIHHHHHH", 2, machine, 1, base, header_size,
            0, 0, header_size, phentsize, phnum, 0, 0, 0)
    else:
        header = struct.pack(
            endian + "HHIQQQIHHHHHH", 2, machine, 1, base, header_size,
            0, 0, header_size, phentsize, phnum, 0, 0, 0)
    if bits == 32:
        headers = [
            struct.pack(endian + program_format, 1, 0, base, base, total,
                        total, 5, 0x1000),
            struct.pack(endian + program_format, 3, interpreter_offset,
                        base + interpreter_offset, base + interpreter_offset,
                        len(interpreter_bytes), len(interpreter_bytes), 4, 1),
            struct.pack(endian + program_format, 2, dynamic_offset,
                        base + dynamic_offset, base + dynamic_offset,
                        len(dynamic), len(dynamic), 6, 8),
        ]
    else:
        headers = [
            struct.pack(endian + program_format, 1, 5, 0, base, base, total,
                        total, 0x1000),
            struct.pack(endian + program_format, 3, 4, interpreter_offset,
                        base + interpreter_offset, base + interpreter_offset,
                        len(interpreter_bytes), len(interpreter_bytes), 1),
            struct.pack(endian + program_format, 2, 6, dynamic_offset,
                        base + dynamic_offset, base + dynamic_offset,
                        len(dynamic), len(dynamic), 8),
        ]
    return bytes(ident) + header + b"".join(headers) + interpreter_bytes \
        + bytes(strtab) + dynamic


class TestElfDependencies(unittest.TestCase):
    def test_inspect_elf_32_and_64_little_and_big_endian(self):
        for bits, endian in ((32, "<"), (32, ">"), (64, "<")):
            with self.subTest(bits=bits, endian=endian):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "binary"
                    path.write_bytes(_make_elf(
                        bits=bits, endian=endian, needed=("libc.so.6",)))
                    info = deps.inspect_elf(path)
                    self.assertTrue(info["ok"])
                    self.assertEqual(info["bits"], bits)
                    self.assertEqual(info["endian"],
                                     "little" if endian == "<" else "big")
                    self.assertEqual(info["interpreter"], "/lib/ld.so.1")
                    self.assertEqual(info["needed"], ["libc.so.6"])

    def test_inspect_elf_rejects_non_elf(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "script.sh"
            path.write_text("#!/bin/sh\n", encoding="utf-8")
            info = deps.inspect_elf(path)
            self.assertFalse(info["ok"])
            self.assertIn("not an ELF", info["error"])

    def test_inspect_elf_reads_rpath_and_runpath(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "binary"
            path.write_bytes(_make_elf(
                needed=("libc.so.6",),
                rpath=["/opt/lib", "$ORIGIN/../lib"],
                runpath=["/srv/lib"]))
            info = deps.inspect_elf(path)
            self.assertEqual(info["rpath"],
                             ["/opt/lib", "$ORIGIN/../lib"])
            self.assertEqual(info["runpath"], ["/srv/lib"])

    def test_audit_uses_runpath_and_origin_for_dependency_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/bin/private").mkdir(parents=True)
            (root / "usr/bin/httpd").write_bytes(_make_elf(
                interpreter="", needed=("libc.so.6",),
                runpath=["$ORIGIN/private"]))
            (root / "usr/bin/private/libc.so.6").write_bytes(_make_elf(
                interpreter="", needed=()))
            audit = deps.audit_rootfs(root, ["/usr/bin/httpd"])
            self.assertEqual(audit["missing"], [])
            self.assertTrue(any(
                item["path"] == "/usr/bin/private/libc.so.6"
                for item in audit["inspected"]))

    def test_audit_and_symlink_steps_find_relocated_libraries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/bin").mkdir(parents=True)
            (root / "opt/lib").mkdir(parents=True)
            (root / "usr/bin/httpd").write_bytes(_make_elf(
                needed=("libc.so.6",)))
            (root / "opt/lib/ld.so.1").write_bytes(_make_elf(
                interpreter="", needed=()))
            (root / "opt/lib/libc.so.6").write_bytes(_make_elf(
                interpreter="", needed=()))

            audit = deps.audit_rootfs(root, ["/usr/bin/httpd"])
            self.assertEqual(len(audit["unresolved_targets"]), 0)
            self.assertEqual(
                {item["name"] for item in audit["missing"]},
                {"ld.so.1", "libc.so.6"})
            by_name = {item["name"]: item for item in audit["missing"]}
            self.assertEqual(by_name["ld.so.1"]["alternatives"],
                             ["/opt/lib/ld.so.1"])
            self.assertEqual(by_name["libc.so.6"]["alternatives"],
                             ["/opt/lib/libc.so.6"])

            steps = deps.missing_dependency_steps(
                root, ["/lib/ld.so.1", "/lib/libc.so.6"])
            self.assertEqual(steps, [
                {"kind": "symlink",
                 "args": {"link": "/lib/ld.so.1",
                          "target": "/opt/lib/ld.so.1"}},
                {"kind": "symlink",
                 "args": {"link": "/lib/libc.so.6",
                          "target": "/opt/lib/libc.so.6"}},
            ])

    def test_dependency_steps_do_not_overwrite_present_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            (root / "opt/lib").mkdir(parents=True)
            (root / "lib/libc.so.6").write_bytes(_make_elf(
                interpreter="", needed=()))
            (root / "opt/lib/libc.so.6").write_bytes(_make_elf(
                interpreter="", needed=()))
            self.assertEqual(
                deps.missing_dependency_steps(root, ["/lib/libc.so.6"]), [])


if __name__ == "__main__":
    unittest.main()

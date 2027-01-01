"""Synthetic firmware extraction checks (uImage/LZMA/CPIO)."""
import lzma
import struct
import tempfile
import unittest
from pathlib import Path

from mango.tools.firmware_extract import (
    ExtractionError,
    extract_cpio,
    extract_firmware,
    parse_uimage_header,
)


def cpio_entry(name, data, mode):
    raw_name = name.encode() + b"\x00"
    fields = [0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw_name), 0]
    header = b"070701" + b"".join(f"{value:08X}".encode() for value in fields)
    out = header + raw_name
    out += b"\x00" * ((4 - len(out) % 4) % 4)
    out += data
    out += b"\x00" * ((4 - len(out) % 4) % 4)
    return out


def make_cpio(files):
    blob = b""
    for name, data, mode in files:
        blob += cpio_entry(name, data, mode)
    blob += cpio_entry("TRAILER!!!", b"", 0)
    return blob


def make_uimage(payload, compression):
    name = b"Linux Kernel Image".ljust(32, b"\x00")
    header = struct.pack(">7I4B", 0x27051956, 0, 0, len(payload), 0x80000000,
                         0x803B8000, 0, 5, 5, 2, compression) + name
    return header + payload


class TestFirmwareExtract(unittest.TestCase):
    def test_cpio_extracts_regular_files_and_skips_traversal(self):
        cpio = make_cpio([
            ("bin/", b"", 0o40755),
            ("bin/hello", b"hello\n", 0o100755),
            ("../escape", b"bad", 0o100644),
        ])
        with tempfile.TemporaryDirectory() as folder:
            result = extract_cpio(cpio, Path(folder) / "rootfs")
            self.assertEqual((Path(folder) / "rootfs" / "bin" / "hello").read_bytes(), b"hello\n")
            self.assertIn("../escape", result["skipped"])
            self.assertFalse((Path(folder) / "escape").exists())

    def test_uimage_lzma_cpio_extraction(self):
        cpio = make_cpio([
            ("etc/", b"", 0o40755),
            ("etc/banner", b"DCS test\n", 0o100644),
        ])
        payload = lzma.compress(cpio, format=lzma.FORMAT_ALONE)
        image = b"\x00" * 123 + make_uimage(payload, 3)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fw.bin"
            path.write_bytes(image)
            result = extract_firmware(path, Path(folder) / "out")
            self.assertTrue((Path(folder) / "out" / "rootfs" / "etc" / "banner").is_file())
            self.assertEqual((Path(folder) / "out" / "rootfs" / "etc" / "banner").read_text(),
                             "DCS test\n")
            self.assertTrue(any(step["kind"] == "uimage" for step in result["steps"]))

    def test_nested_embedded_lzma_initramfs(self):
        cpio = make_cpio([("bin/alphapd", b"ELF-test", 0o100755)])
        inner = lzma.compress(cpio, format=lzma.FORMAT_ALONE)
        kernel = b"kernel-prefix" + inner
        image = make_uimage(kernel, 0)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fw.bin"
            path.write_bytes(image)
            result = extract_firmware(path, Path(folder) / "out")
            self.assertTrue((Path(folder) / "out" / "rootfs" / "bin" / "alphapd").is_file())
            self.assertTrue(any(step["kind"] == "embedded-lzma" for step in result["steps"]))

    def test_uimage_header_rejects_truncated_payload(self):
        image = make_uimage(b"short", 0)[:-2]
        with self.assertRaises(ExtractionError):
            parse_uimage_header(image, 0)


if __name__ == "__main__":
    unittest.main()

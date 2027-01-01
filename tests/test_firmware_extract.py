"""Synthetic firmware extraction checks (uImage/LZMA/CPIO/SquashFS)."""
import lzma
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from mango.tools.firmware_extract import (
    ExtractionError,
    extract_cpio,
    extract_firmware,
    extract_squashfs,
    find_squashfs_headers,
    parse_squashfs_header,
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


def make_squashfs_superblock(total_size=4096, compression=4, major=4, endian="<"):
    fields = [
        0x73717368,  # magic: 'hsqs' little-endian, 'sqsh' big-endian
        3, 0, 4096, 0,
        compression, 12, 0, 1, major, 0,
        0, total_size, 0, 0, 0, 0, 0, 0,
    ]
    header = struct.pack(endian + "5I6H8Q", *fields)
    return header.ljust(total_size, b"\x00")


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

    def test_squashfs_superblock_parsing_little_and_big_endian(self):
        for endian in ("<", ">"):
            blob = make_squashfs_superblock(endian=endian)
            info = parse_squashfs_header(blob, 0)
            self.assertEqual(info["endianness"], "little" if endian == "<" else "big")
            self.assertEqual(info["compression_name"], "xz")
            self.assertEqual(info["inodes"], 3)
            self.assertEqual(info["block_size"], 4096)
            self.assertEqual(info["major"], 4)
            self.assertEqual(info["bytes_used"], len(blob))

    def test_find_squashfs_headers_skips_false_magic_and_respects_bounds(self):
        valid = make_squashfs_superblock(total_size=512)
        image = b"hsqs" + b"\x00" * 100 + valid
        headers = find_squashfs_headers(image)
        self.assertEqual([item["offset"] for item in headers], [104])
        bad = bytearray(valid)
        struct.pack_into("<Q", bad, 40, len(valid) + 1)  # bytes_used beyond image
        self.assertEqual(find_squashfs_headers(bytes(bad)), [])

    def test_extract_firmware_uses_unsquashfs_for_embedded_squashfs(self):
        prefix = b"\x03\x00\x00\x00ver. 2.0\x00" + b"\xff" * 20
        image_bytes = prefix + make_squashfs_superblock(total_size=1024)
        calls = []
        symlink_ok = True

        def runner(command):
            nonlocal symlink_ok
            calls.append(command)
            rootfs = Path(command[command.index("-d") + 1])
            (rootfs / "bin").mkdir(parents=True, exist_ok=True)
            (rootfs / "bin" / "httpd").write_bytes(b"ELF-test")
            try:
                (rootfs / "bin" / "busybox").symlink_to("httpd")
            except OSError:
                symlink_ok = False
            (rootfs / "etc").mkdir(parents=True, exist_ok=True)
            (rootfs / "etc" / "banner").write_text("TP test\n", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fw.bin"
            path.write_bytes(image_bytes)
            out = Path(folder) / "out"
            result = extract_firmware(path, out, runner=runner)
            self.assertEqual(result["rootfs"], str(out / "rootfs"))
            self.assertTrue((out / "rootfs" / "etc" / "banner").is_file())
            self.assertEqual(calls[0][0], "unsquashfs")
            self.assertEqual(calls[0][1:3], ["-o", str(len(prefix))])
            self.assertEqual(calls[0][calls[0].index("-d") + 1], str(out / "rootfs"))
            kinds = [step["kind"] for step in result["steps"]]
            self.assertIn("vendor-header", kinds)
            self.assertIn("squashfs", kinds)
            step = next(item for item in result["steps"] if item["kind"] == "squashfs")
            self.assertEqual(step["offset"], len(prefix))
            self.assertEqual(step["compression"], "xz")
            self.assertEqual(step["inodes"], 3)
            files = {item["path"]: item for item in step["files"]}
            self.assertEqual(files["etc/banner"]["type"], "file")
            if symlink_ok:
                self.assertEqual(files["bin/busybox"]["type"], "symlink")
                self.assertEqual(files["bin/busybox"]["target"], "httpd")

    def test_extract_squashfs_reports_missing_tool_and_failed_command(self):
        header = parse_squashfs_header(make_squashfs_superblock(total_size=512), 0)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ExtractionError) as missing:
                extract_squashfs(Path(folder) / "fw.bin", Path(folder) / "rootfs", 0, header,
                                 runner=lambda command: (_ for _ in ()).throw(FileNotFoundError()))
            self.assertIn("squashfs-tools", str(missing.exception))
            with self.assertRaises(ExtractionError) as failed:
                extract_squashfs(Path(folder) / "fw.bin", Path(folder) / "rootfs", 0, header,
                                 runner=lambda command: subprocess.CompletedProcess(
                                     command, 1, "", "bad superblock"))
            self.assertIn("unsquashfs failed", str(failed.exception))


if __name__ == "__main__":
    unittest.main()

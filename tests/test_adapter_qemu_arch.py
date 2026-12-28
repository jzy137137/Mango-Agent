import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic.adapter_executor import AdapterExecutor


def _elf(machine, little=True):
    endian = "<" if little else ">"
    header = bytearray(20)
    header[:4] = b"\x7fELF"
    header[4] = 1  # 32-bit
    header[5] = 1 if little else 2
    header[18:20] = struct.pack(endian + "H", machine)
    return bytes(header)


class TestQemuArchSelection(unittest.TestCase):
    def _make(self, tmp):
        root = Path(tmp) / "rootfs"
        (root / "bin").mkdir(parents=True)
        (root / "qemu-mips-static").write_bytes(b"x")
        (root / "qemu-mipsel-static").write_bytes(b"x")
        return root

    def test_mipsel_uses_qemu_mipsel(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._make(td)
            (root / "bin/httpd").write_bytes(_elf(8, little=True))
            out = AdapterExecutor(root)._qemu_args(["/bin/httpd"])
            self.assertEqual(out[2], "/qemu-mipsel-static")

    def test_mips_big_endian_uses_qemu_mips(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._make(td)
            (root / "bin/httpd").write_bytes(_elf(8, little=False))
            out = AdapterExecutor(root)._qemu_args(["/bin/httpd"])
            self.assertEqual(out[2], "/qemu-mips-static")

    def test_missing_correct_qemu_is_installed_from_host_bin(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            (root / "bin").mkdir(parents=True)
            (root / "bin/httpd").write_bytes(_elf(8, little=True))
            (root / "qemu-mips-static").write_bytes(b"wrong-endian")
            hostbin = Path(td) / "hostbin"
            hostbin.mkdir()
            (hostbin / "qemu-mipsel-static").write_bytes(b"correct")
            with patch("mango.dynamic.adapter_executor.HOST_BIN_DIR", hostbin):
                out = AdapterExecutor(root)._qemu_args(["/bin/httpd"])
            self.assertEqual(out[2], "/qemu-mipsel-static")
            self.assertEqual(
                (root / "qemu-mipsel-static").read_bytes(), b"correct")

    def test_missing_all_qemu_is_installed_from_host_bin_by_elf(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            (root / "bin").mkdir(parents=True)
            (root / "bin/httpd").write_bytes(_elf(8, little=True))
            hostbin = Path(td) / "hostbin"
            hostbin.mkdir()
            (hostbin / "qemu-mipsel-static").write_bytes(b"correct")
            with patch("mango.dynamic.adapter_executor.HOST_BIN_DIR", hostbin):
                out = AdapterExecutor(root)._qemu_args(["/bin/httpd"])
            self.assertEqual(out[2], "/qemu-mipsel-static")
            self.assertEqual(
                (root / "qemu-mipsel-static").read_bytes(), b"correct")


if __name__ == "__main__":
    unittest.main()

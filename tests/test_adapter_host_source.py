import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic.adapter_executor import _resolve_host_source


class TestHostSourceResolution(unittest.TestCase):
    def test_relative_qemu_name_resolves_in_host_bin(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = Path(td) / "bin"
            bindir.mkdir()
            qemu = bindir / "qemu-mips-static"
            qemu.write_text("x", encoding="utf-8")
            with patch("mango.dynamic.adapter_executor.HOST_BIN_DIR", bindir):
                self.assertEqual(_resolve_host_source("qemu-mips-static"), qemu)
                self.assertIsNone(_resolve_host_source("does-not-exist"))
                absolute = Path(td) / "elsewhere.so"
                absolute.write_text("x", encoding="utf-8")
                self.assertEqual(_resolve_host_source(str(absolute)), absolute)


if __name__ == "__main__":
    unittest.main()

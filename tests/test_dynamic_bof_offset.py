import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import dynamic_bof
from mango.dynamic import dynamic_bof_offset


class TestDynamicBofOffset(unittest.TestCase):
    def test_offset_of_maps_cyclic_fragments(self):
        pattern = dynamic_bof.cyclic(256)
        for offset in (0, 4, 37, 100):
            fragment = pattern[offset:offset + 4].encode("latin-1")
            little = int.from_bytes(fragment, "little")
            big = int.from_bytes(fragment, "big")
            self.assertEqual(dynamic_bof_offset.offset_of(little), offset)
            self.assertEqual(dynamic_bof_offset.offset_of(big), offset)
        self.assertIsNone(dynamic_bof_offset.offset_of(0))

    def test_registers_parses_pc_and_link_register(self):
        text = ("pc 0x00041234 0x1234\n"
                "lr 0x41424344 0x44434241\n"
                "sp 0x7fff0000\n")
        regs = dynamic_bof_offset.registers(text)
        self.assertEqual(regs["pc"], 0x41234)
        self.assertEqual(regs["lr"], 0x41424344)
        self.assertEqual(regs["sp"], 0x7fff0000)

    def test_gdb_architecture_and_endian(self):
        self.assertEqual(dynamic_bof_offset.gdb_settings("armel"), ("arm", "little"))
        self.assertEqual(dynamic_bof_offset.gdb_settings("mipsel"), ("mips", "little"))
        self.assertEqual(dynamic_bof_offset.gdb_settings("mips"), ("mips", "big"))

    def test_verdict_reports_pc_and_link_offsets(self):
        result = {"ok": True, "results": [{
            "length": 128, "offset_pc": 120, "offset_link": 96,
            "link_register": "lr"}]}
        text = dynamic_bof_offset.verdict(result)
        self.assertIn("PC", text)
        self.assertIn("偏移 120", text)
        self.assertIn("lr", text)
        self.assertIn("偏移 96", text)
        self.assertIn("没拿到可控证据",
                      dynamic_bof_offset.verdict({"ok": True, "results": [
                          {"length": 64, "offset_pc": None, "offset_link": None}]}))

    def test_probe_without_gdb_does_not_claim_success(self):
        with patch.object(dynamic_bof_offset, "find_gdb", return_value=None):
            result = dynamic_bof_offset.probe(
                {}, lambda pattern: {}, [64], log=lambda *_: None)
        self.assertFalse(result["ok"])
        self.assertIn("gdb-multiarch", result["reason"])

    def test_cli_passes_offset_lengths(self):
        import agent
        fake = {
            "binary": "bin/httpd", "runtime": "qemu-gdb+arm",
            "gdb": "/usr/bin/gdb-multiarch",
            "results": [{"function": "formX", "verdict": "hit",
                         "results": [], "error": ""}],
            "report_json": "bof-offset.json", "report_md": "bof-offset.md",
        }
        with tempfile.TemporaryDirectory() as tmp:
            argv = ["agent.py", "bof", tmp, "--offset", "--lengths",
                    "128,256", "--only", "formX"]
            with patch.object(sys, "argv", argv), \
                    patch.object(dynamic_bof_offset, "run_for_folder",
                                 return_value=fake) as offset, \
                    redirect_stdout(io.StringIO()):
                agent.main()
            self.assertEqual(offset.call_args.kwargs["lengths"], [128, 256])
            self.assertEqual(offset.call_args.kwargs["only"], "formX")


if __name__ == "__main__":
    unittest.main()

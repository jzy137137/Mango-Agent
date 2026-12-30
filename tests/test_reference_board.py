import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import agent
from mango.dynamic import reference_board


class TestReferenceBoardPure(unittest.TestCase):
    def test_select_lines_requires_the_three_ordered_stages(self):
        execution = "abc12345"
        kernel = ("[    0.468912] VFS: Mounted root (ext2 filesystem) "
                  "on device 254:0.")
        serial = "\n".join([
            "noise",
            kernel,
            "~ # ",
            "PID1=init",
            f"MANGO-RV64-{execution}",
        ])
        self.assertEqual(
            reference_board.select_lines(serial, execution),
            [kernel, "PID1=init", f"MANGO-RV64-{execution}"])
        self.assertEqual(
            reference_board.select_lines(
                f"{kernel}\nPID1=init\nMANGO-RV64-other\n",
                execution),
            [kernel, "PID1=init"])

    def test_stage_receipts_mark_missing_stages(self):
        stages = reference_board.stage_receipts(["kernel", "PID1=init"])
        self.assertEqual([s["id"] for s in stages],
                         ["kernel", "userspace", "http"])
        self.assertTrue(stages[0]["observed"])
        self.assertTrue(stages[1]["observed"])
        self.assertFalse(stages[2]["observed"])
        self.assertIsNone(stages[2]["line"])

    def test_validate_assets_uses_exact_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            contents = {"bbl64.bin": b"bbl",
                        "kernel-riscv64.bin": b"kernel",
                        "root-riscv64.bin": b"root"}
            for name, data in contents.items():
                (root / name).write_bytes(data)
            hashes = {name: hashlib.sha256(data).hexdigest()
                      for name, data in contents.items()}
            with mock.patch.object(reference_board, "ASSET_SHA256", hashes):
                self.assertEqual(reference_board.validate_assets(root),
                                 hashes)
                (root / "root-riscv64.bin").write_bytes(b"tampered")
                with self.assertRaises(ValueError) as raised:
                    reference_board.validate_assets(root)
                self.assertIn("root-riscv64.bin",
                              str(raised.exception))

    def test_probe_commands_include_execution_token(self):
        commands = reference_board.probe_commands("deadbeef")
        self.assertIn("MANGO-RV64-deadbeef", commands)
        self.assertIn("http://127.0.0.1:8080/health.txt", commands)
        self.assertIn("PROBE_FINISHED", commands)


@unittest.skipUnless(os.name == "posix",
                     "TinyEMU serial observation test requires POSIX select")
class TestReferenceBoardExecution(unittest.TestCase):
    def test_fake_emulator_produces_verified_receipt_and_stable_conditions(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            assets = root / "assets"
            assets.mkdir()
            contents = {"bbl64.bin": b"bbl",
                        "kernel-riscv64.bin": b"kernel",
                        "root-riscv64.bin": b"root"}
            for name, data in contents.items():
                (assets / name).write_bytes(data)
            hashes = {name: hashlib.sha256(data).hexdigest()
                      for name, data in contents.items()}
            emulator = root / "temu"
            emulator.write_text("\n".join([
                "#!/usr/bin/env python3",
                "import re, sys",
                "if '-h' in sys.argv:",
                "    print('temu version 2019-12-21, Copyright (c) 2016-2018 Fabrice Bellard')",
                "    raise SystemExit(0)",
                "print('[    0.468912] VFS: Mounted root (ext2 filesystem) on device 254:0.', flush=True)",
                "print('~ # ', end='', flush=True)",
                "pid1 = token = False",
                "for line in sys.stdin:",
                "    if not pid1 and line.strip().startswith('stty'):",
                "        print(); print('PID1=init', flush=True); pid1 = True",
                "    match = re.search(r'MANGO-RV64-[0-9a-fA-F]+', line)",
                "    if match and not token:",
                "        print(match.group(0), flush=True); token = True",
                "    if 'PROBE_FINISHED' in line:",
                "        print('PROBE_FINISHED', flush=True); break",
                "",
            ]), encoding="utf-8")
            emulator.chmod(0o755)
            with mock.patch.object(reference_board, "ASSET_SHA256", hashes):
                first = reference_board.run_reference_board(
                    str(emulator), str(assets), execution_id="deadbeef",
                    timeout=5.0, log=lambda *args: None)
                second = reference_board.run_reference_board(
                    str(emulator), str(assets), execution_id="cafebabe",
                    timeout=5.0, log=lambda *args: None)
            self.assertEqual(first["status"], "verified")
            self.assertEqual(first["reason"], "probe_finished")
            self.assertTrue(all(s["observed"] for s in first["stages"]))
            self.assertEqual(first["selected_lines"][0],
                             "[    0.468912] VFS: Mounted root (ext2 filesystem) "
                             "on device 254:0.")
            self.assertEqual(first["selected_lines"][1], "PID1=init")
            self.assertEqual(first["selected_lines"][2],
                             "MANGO-RV64-deadbeef")
            self.assertEqual(first["conditions_sha256"],
                             second["conditions_sha256"])
            self.assertNotEqual(first["execution_id"], second["execution_id"])
            self.assertIsInstance(
                first["emulator"]["matches_fwmap_known_sha256"], bool)

    def test_cli_writes_receipt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            assets = root / "assets"
            assets.mkdir()
            contents = {"bbl64.bin": b"bbl",
                        "kernel-riscv64.bin": b"kernel",
                        "root-riscv64.bin": b"root"}
            for name, data in contents.items():
                (assets / name).write_bytes(data)
            hashes = {name: hashlib.sha256(data).hexdigest()
                      for name, data in contents.items()}
            emulator = root / "temu"
            emulator.write_text("\n".join([
                "#!/usr/bin/env python3",
                "import sys",
                "if '-h' in sys.argv:",
                "    print('temu version 2019-12-21, Copyright (c) 2016-2018 Fabrice Bellard')",
                "    raise SystemExit(0)",
                "print('[    0.1] VFS: Mounted root (ext2 filesystem) on device 254:0.', flush=True)",
                "print('~ # ', end='', flush=True)",
                "for line in sys.stdin:",
                "    if line.strip().startswith('stty'):",
                "        print(); print('PID1=init', flush=True)",
                "    if 'MANGO-RV64-c11e1234' in line:",
                "        print('MANGO-RV64-c11e1234', flush=True)",
                "    if 'PROBE_FINISHED' in line:",
                "        print('PROBE_FINISHED', flush=True); break",
                "",
            ]), encoding="utf-8")
            emulator.chmod(0o755)
            out = root / "receipt.json"
            serial_out = root / "serial.log"
            with mock.patch.object(reference_board, "ASSET_SHA256", hashes):
                rc = reference_board.main([
                    "--temu", str(emulator), "--assets", str(assets),
                    "--out", str(out), "--serial-out", str(serial_out),
                    "--timeout", "5", "--execution-id", "c11e1234",
                ])
            self.assertEqual(rc, 0)
            document = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(document["status"], "verified")
            self.assertEqual(document["execution_id"], "c11e1234")
            self.assertTrue(serial_out.is_file())


class TestAgentReferenceBoardEntry(unittest.TestCase):
    def test_agent_cli_forwards_reference_board_arguments(self):
        expected = [
            "--temu", "/temu", "--assets", "/assets",
            "--out", "/receipt.json", "--timeout", "12.5",
            "--serial-out", "/serial.log",
            "--execution-id", "abcdef12",
            "--expect-emulator-sha256", "a" * 64,
        ]
        argv = ["agent.py", "reference-board"] + expected
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(reference_board, "main", return_value=0) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                agent.main()
        self.assertEqual(caught.exception.code, 0)
        run.assert_called_once_with(expected)


if __name__ == "__main__":
    unittest.main()

"""Regression tests for configuration-driven runtime byte hooks."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import runtime_hook
from mango.dynamic import dynamic_runner


class TestRuntimeHook(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.binary = self.root / "firmware.bin"
        self.original = b"ABCDEFGH"
        self.binary.write_bytes(self.original)
        self.sha = hashlib.sha256(self.original).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def hook(self, filename="hook.json", **overrides):
        data = {"schema": "mango-runtime-hook/1",
                "name": "test-patch",
                "target_sha256": self.sha,
                "description": "unit test",
                "patches": [{"offset": "0x2", "expect": "4344",
                             "write": "5859", "note": "change CD to XY"}]}
        data.update(overrides)
        path = self.root / filename
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_apply_hook_creates_copy_and_metadata(self):
        meta = runtime_hook.apply_hooks(self.binary, [self.hook()], self.root / "hook-out")
        hooked = Path(meta["hooked_binary"])
        self.assertEqual(self.binary.read_bytes(), self.original)
        self.assertEqual(hooked.read_bytes(), b"ABXYEFGH")
        self.assertEqual(meta["original_sha256"], self.sha)
        self.assertEqual(meta["hooked_sha256"],
                         hashlib.sha256(b"ABXYEFGH").hexdigest())
        self.assertEqual(meta["hooks"][0]["patches"][0]["expect"], "4344")
        saved = json.loads((self.root / "hook-out" / "runtime_hook.json").read_text())
        self.assertEqual(saved["hooked_sha256"], meta["hooked_sha256"])

    def test_wrong_target_sha_fails_closed(self):
        p = self.hook(target_sha256="0" * 64)
        with self.assertRaisesRegex(runtime_hook.HookError, "target_sha256"):
            runtime_hook.apply_hooks(self.binary, [p], self.root / "hook-out")
        self.assertFalse((self.root / "hook-out" / "firmware.bin.hooked").exists())

    def test_wrong_expect_bytes_fails_closed(self):
        p = self.hook(patches=[{"offset": "0x2", "expect": "ffff",
                                "write": "5859"}])
        with self.assertRaisesRegex(runtime_hook.HookError, "expected bytes"):
            runtime_hook.apply_hooks(self.binary, [p], self.root / "hook-out")
        self.assertFalse((self.root / "hook-out" / "firmware.bin.hooked").exists())

    def test_out_of_range_patch_fails(self):
        p = self.hook(patches=[{"offset": "0x80", "expect": "41", "write": "42"}])
        with self.assertRaisesRegex(runtime_hook.HookError, "outside"):
            runtime_hook.apply_hooks(self.binary, [p], self.root / "hook-out")

    def test_multiple_hooks_apply_in_order(self):
        p1 = self.hook("one.json", name="one",
                       patches=[{"offset": 0, "expect": "4142", "write": "3132"}])
        p2 = self.hook("two.json", name="two",
                       patches=[{"offset": 4, "expect": "4546", "write": "3738"}])
        meta = runtime_hook.apply_hooks(self.binary, [p1, p2], self.root / "hook-out")
        self.assertEqual(Path(meta["hooked_binary"]).read_bytes(), b"12CD78GH")

    def test_run_for_folder_applies_hook_and_updates_effective_hash(self):
        report = {"binary": str(self.binary), "binary_sha256": self.sha,
                  "function": "demo", "address": "0x1",
                  "dynamic_queue": [{"chain_index": 0}]}
        (self.root / "report.json").write_text(json.dumps(report), encoding="utf-8")
        captured = {}
        rootfs = self.root / "rootfs"
        (rootfs / "tmp").mkdir(parents=True)

        def fake_run_queue(rep, binary, **kwargs):
            captured["report_sha"] = rep["binary_sha256"]
            captured["binary"] = binary
            return {"measurements": {"runtime": None}, "counts": {},
                    "verdicts": {}, "results": []}

        with mock.patch.object(dynamic_runner, "run_queue", side_effect=fake_run_queue), \
            mock.patch.object(dynamic_runner, "write_outputs",
                               return_value=(Path("dynamic.json"), Path("dynamic.md"))), \
             mock.patch.object(dynamic_runner, "attach_to_report"):
            result = dynamic_runner.run_for_folder(
                self.root, rootfs=str(rootfs), hook_files=[self.hook()])
        hooked_sha = hashlib.sha256(b"ABXYEFGH").hexdigest()
        self.assertEqual(captured["report_sha"], hooked_sha)
        staged = rootfs / "tmp" / "mango-runtime-hook" / "firmware.bin"
        self.assertEqual(captured["binary"], str(staged))
        self.assertEqual(staged.read_bytes(), b"ABXYEFGH")
        self.assertEqual(result["runtime_hooks"]["original_sha256"], self.sha)
        self.assertEqual(result["runtime_hooks"]["hooked_sha256"], hooked_sha)
        self.assertEqual(result["runtime_hooks"]["staged_binary"], str(staged))

    def test_verify_hook_records_handler_reachability(self):
        (self.root / "dynamic.json").write_text(json.dumps({"results": []}), encoding="utf-8")
        result = {"runtime_hooks": {"hooked_sha256": "x"},
                  "verdicts": {"dynamic_no_crash": 1}}
        fake = {"counts": {"chains_checked": 1, "handler_reached_chains": 1}}
        with mock.patch("mango.dynamic.dynamic_reachability.run_for_folder",
                        return_value=fake) as run:
            verification = runtime_hook.verify_hook_reachability(self.root, result)
        run.assert_called_once()
        self.assertEqual(verification["status"], "verified")
        self.assertTrue(verification["verified"])
        saved = json.loads((self.root / "dynamic.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["hook_verification"]["counts"]["handler_reached_chains"], 1)


if __name__ == "__main__":
    unittest.main()

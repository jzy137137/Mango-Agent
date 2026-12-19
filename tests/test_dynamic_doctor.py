"""Tests for the read-only dyn-doctor readiness contract."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import dynamic_doctor
from mango.dynamic import dynamic_runner


class TestDynamicDoctor(unittest.TestCase):
    def _ready(self, tmp):
        folder = Path(tmp) / "study"
        folder.mkdir()
        binary = Path(tmp) / "httpd"
        binary.write_bytes(b"\x7fELFdummy")
        rootfs = Path(tmp) / "rootfs"
        rootfs.mkdir()
        report = {
            "function": "formTest",
            "dynamic_queue": [{"chain_index": 0, "source_param": "x"}],
            "endpoints": [{"endpoint": "/goform/test"}],
            "binary": str(binary),
        }
        (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
        return folder, binary, rootfs

    def test_ready_contract_and_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, binary, rootfs = self._ready(tmp)
            with mock.patch.object(dynamic_runner, "find_runtime",
                                   return_value={"label": "chroot+qemu-arm"}), \
                    mock.patch.object(dynamic_doctor.sys, "platform", "linux"):
                doc = dynamic_doctor.check_for_folder(
                    folder, binary=str(binary), rootfs=str(rootfs),
                    arch="armel", host="192.168.0.1", port=80,
                    bootstrap_path="/main.html")
            self.assertTrue(doc["ready"])
            self.assertEqual(doc["dynamic_queue"], 1)
            self.assertEqual(doc["arch"], "armel")
            self.assertTrue(any(c["id"] == "runtime" and c["ok"] for c in doc["checks"]))
            command = " ".join(doc["next_command"])
            self.assertIn("dyn", command)
            self.assertIn("--bootstrap /main.html", command)
            self.assertNotIn("--scan", command)

    def test_missing_report_is_not_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = dynamic_doctor.check_for_folder(Path(tmp))
            self.assertFalse(doc["ready"])
            self.assertTrue(any(c["id"] == "report" and not c["ok"]
                                for c in doc["checks"]))

    def test_no_queue_or_stale_hash_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, binary, rootfs = self._ready(tmp)
            report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            report["dynamic_queue"] = []
            report["binary_sha256"] = "0" * 64
            (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
            with mock.patch.object(dynamic_runner, "find_runtime",
                                   return_value={"label": "chroot+qemu-arm"}), \
                    mock.patch.object(dynamic_doctor.sys, "platform", "linux"):
                doc = dynamic_doctor.check_for_folder(
                    folder, binary=str(binary), rootfs=str(rootfs), arch="armel")
            self.assertFalse(doc["ready"])
            ids = {c["id"]: c["ok"] for c in doc["checks"]}
            self.assertFalse(ids["dynamic_queue"])
            self.assertFalse(ids["binary_sha256"])
            self.assertEqual(doc["next_command"], [])


if __name__ == "__main__":
    unittest.main()

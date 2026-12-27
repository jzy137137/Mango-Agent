"""Tests for the new-firmware runtime->auto_loop connector."""
import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import new_firmware_runner


class TestNewFirmwareRunner(unittest.TestCase):
    def test_queued_folders_skips_reports_without_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, queue in (("a", [{"chain_index": 0}]), ("b", [])):
                (root / name).mkdir()
                (root / name / "report.json").write_text(
                    json.dumps({"function": name, "dynamic_queue": queue}), encoding="utf-8")
            self.assertEqual([p.name for p in new_firmware_runner._queued_folders(root)], ["a"])


if __name__ == "__main__":
    unittest.main()

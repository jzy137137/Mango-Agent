import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import auto_batch


class TestAutoBatch(unittest.TestCase):
    def test_batch_records_skips_and_truth_recall(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            root.mkdir()
            for name, function, queue in (
                    ("C0179-a0", "formSetCfm", [{"chain_index": 3}]),
                    ("C0003-a0", "formQuickIndex", [])):
                d = root / name
                d.mkdir()
                (d / "report.json").write_text(json.dumps({
                    "function": function, "dynamic_queue": queue}))
            truth = Path(tmp) / "truth.json"
            truth.write_text(json.dumps({"functions": {
                "formsetcfm": ["CVE-1"], "formquickindex": ["CVE-2"],
                "missing": ["CVE-3"]}}))
            with mock.patch.object(auto_batch.auto_loop, "run_for_folder",
                                   return_value={"status": "positive",
                                                 "dynamic_verdicts": {"dynamic_crash": 1},
                                                 "positive_chains": [{"chain_index": 3}],
                                                 "dynamic_ran": True,
                                                 "environment": {"profile": "ac15-httpd"}}):
                summary = auto_batch.run_batch(
                    root, rootfs=tmp, truth_path=truth,
                    log=lambda *a: None)
            self.assertEqual(len(summary["records"]), 2)
            by = {r["function"]: r for r in summary["records"]}
            self.assertEqual(by["formSetCfm"]["status"], "positive")
            self.assertEqual(by["formQuickIndex"]["status"], "skipped_no_queue")
            self.assertEqual(summary["truth"]["truth_tested"], 1)
            self.assertEqual(summary["truth"]["truth_positive_functions"],
                             ["formsetcfm"])
            self.assertEqual(summary["truth"]["recall_on_tested_truth"], 1.0)
            self.assertIn("missing", summary["truth"]["truth_untested"])
            self.assertTrue((root / "auto-batch-summary.json").is_file())


if __name__ == "__main__":
    unittest.main()

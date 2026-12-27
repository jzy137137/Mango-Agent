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

    def test_resume_reuses_auto_loop_without_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            folder = root / "C0001"
            folder.mkdir(parents=True)
            (folder / "report.json").write_text(json.dumps({
                "function": "formSetCfm", "dynamic_queue": [{"chain_index": 0}]}))
            (folder / "auto-loop.json").write_text(json.dumps({
                "status": "positive", "dynamic_verdicts": {"dynamic_crash": 1},
                "positive_chains": [{"chain_index": 0}], "dynamic_ran": True,
                "environment": {"profile": "ac15-httpd"}}))
            truth = Path(tmp) / "truth.json"
            truth.write_text(json.dumps({"functions": {"formsetcfm": []}}))
            with mock.patch.object(auto_batch.auto_loop, "run_for_folder") as run:
                summary = auto_batch.run_batch(
                    root, rootfs=tmp, truth_path=truth, resume=True,
                    log=lambda *a: None)
            run.assert_not_called()
            self.assertTrue(summary["records"][0]["resumed"])
            self.assertEqual(summary["records"][0]["status"], "positive")
            self.assertEqual(summary["truth"]["recall_on_tested_truth"], 1.0)

    def test_truth_error_does_not_discard_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            folder = root / "C0001"
            folder.mkdir(parents=True)
            (folder / "report.json").write_text(json.dumps({
                "function": "formSetCfm", "dynamic_queue": []}))
            summary = auto_batch.run_batch(
                root, rootfs=tmp, truth_path=Path(tmp) / "missing.json",
                log=lambda *a: None)
            self.assertEqual(len(summary["records"]), 1)
            self.assertIn("truth_error", summary)
            self.assertTrue((root / "auto-batch-summary.json").is_file())


if __name__ == "__main__":
    unittest.main()

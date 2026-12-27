"""Tests for the one-command firmware case runner."""
import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import case_runner


class TestCaseRunner(unittest.TestCase):
    def test_score_positive_missing_and_untested(self):
        with tempfile.TemporaryDirectory() as tmp:
            truth = Path(tmp) / "truth.json"
            truth.write_text(json.dumps(
                {"functions": {"A": [], "B": [], "C": []}}), encoding="utf-8")
            out = case_runner._score(truth, [
                {"function": "a", "status": "positive"},
                {"function": "B", "status": "no_positive"},
            ])
        self.assertEqual(out["old_positive"], 3)
        self.assertEqual(out["truth_tested"], 2)
        self.assertEqual(out["positive_functions"], ["a"])
        self.assertEqual(out["missing"], ["b"])
        self.assertEqual(out["truth_untested"], ["c"])
        self.assertEqual(out["recall_on_tested_truth"], 0.5)

    def test_case_manifests_have_required_fields(self):
        cases = sorted(case_runner.CASES_DIR.glob("*.json"))
        self.assertEqual(len(cases), 6)
        for path in cases:
            case = json.loads(path.read_text(encoding="utf-8"))
            for key in ("id", "name", "adapter", "rootfs", "binary",
                        "reports", "truth"):
                self.assertIn(key, case)
            self.assertTrue(case_runner._path(case["truth"]).is_file())

    def test_unknown_case_is_rejected(self):
        with self.assertRaises(SystemExit):
            case_runner.load_case("not-a-real-case")


if __name__ == "__main__":
    unittest.main()

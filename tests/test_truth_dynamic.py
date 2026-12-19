"""Synthetic tests for the dynamic-truth evaluator."""
import json
import tempfile
import unittest
from pathlib import Path

from mango.evaluation import truth_dynamic


def dynamic(function, *verdicts):
    return {"function": function, "results": [
        {"function": function, "chain_index": i, "verdict": verdict}
        for i, verdict in enumerate(verdicts)]}


class TestTruthDynamic(unittest.TestCase):
    def setUp(self):
        self.truth = {"functions": {"FormA": ["CVE-1"], "formB": ["CVE-2"],
                                    "formC": ["CVE-3"]}}

    def test_counts_positive_functions_and_marks_metrics_not_estimable(self):
        records = [
            dynamic("FormA", "dynamic_confirmed", "dynamic_no_crash"),
            dynamic("formB", "dynamic_no_crash"),
            dynamic("formD", "dynamic_crash"),
        ]
        result = truth_dynamic.evaluate(records, self.truth)
        self.assertEqual(result["truth_total"], 3)
        self.assertEqual(result["truth_tested"], 2)
        self.assertEqual(result["truth_untested"], ["formc"])
        self.assertEqual(result["truth_positive"], 1)
        self.assertEqual(result["truth_confirmed"], 1)
        self.assertEqual(result["truth_crash"], 0)
        self.assertEqual(result["dynamic_positive_functions"], ["forma", "formd"])
        self.assertEqual(result["positive_functions_outside_truth"], ["formd"])
        self.assertEqual(result["metrics"]["recall_observed_on_tested_truth"], 0.5)
        self.assertEqual(result["metrics"]["observed_hit_fraction_of_all_truth"], 0.3333)
        self.assertIsNone(result["metrics"]["precision"])
        self.assertIsNone(result["metrics"]["accuracy"])

    def test_merge_replaces_chain_by_index_without_dropping_other_chains(self):
        base = [dynamic("formA", "dynamic_no_crash", "dynamic_crash")]
        overlay = [dynamic("formA", "dynamic_crash")]
        merged = truth_dynamic.merge_records(base, overlay)
        self.assertEqual([row["verdict"] for row in merged[0]["results"]],
                         ["dynamic_crash", "dynamic_crash"])
        # The original input must not be mutated.
        self.assertEqual(base[0]["results"][0]["verdict"], "dynamic_no_crash")

    def test_load_records_rejects_duplicate_functions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a").mkdir()
            (root / "b").mkdir()
            for folder in ("a", "b"):
                (root / folder / "dynamic.json").write_text(
                    json.dumps(dynamic("formA", "dynamic_no_crash")), encoding="utf-8")
            with self.assertRaises(ValueError):
                truth_dynamic.load_records([root])

    def test_cli_writes_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dynamic.json").write_text(
                json.dumps(dynamic("formA", "dynamic_crash")), encoding="utf-8")
            truth = root / "truth.json"
            truth.write_text(json.dumps(self.truth), encoding="utf-8")
            out_json, out_md = root / "out.json", root / "out.md"
            code = truth_dynamic.main([str(root), "--truth", str(truth),
                                       "--json-out", str(out_json), "--md-out", str(out_md)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out_json.read_text(encoding="utf-8"))["truth_positive"], 1)
            self.assertIn("recall on tested truth: 1.0", out_md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

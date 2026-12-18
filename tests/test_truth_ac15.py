"""Function-level AC15 truth evaluation checks. Synthetic reports only."""
import unittest

from mango.evaluation import truth_ac15


class TestTruthEvaluation(unittest.TestCase):
    def setUp(self):
        self.truth = {"functions": {"formA": ["CVE-1"], "formB": ["CVE-2"]}}

    def test_counts_cve_hits_and_dead_code(self):
        reports = [
            {"function": "formA", "keep": {"decision": "keep", "entry_role": "handler"}},
            {"function": "formB", "keep": {"decision": "demoted", "entry_role": "handler"}},
            {"function": "sub_dead", "keep": {"decision": "filtered", "entry_role": "unreachable"}},
        ]
        result = truth_ac15.evaluate(reports, self.truth)
        self.assertEqual(result["kept"], 1)
        self.assertEqual(result["cve_kept"], 1)
        self.assertEqual(result["recall"], 0.5)
        self.assertEqual(result["dead_code"], ["sub_dead"])
        self.assertEqual(result["cve_missed"], ["formb"])
        self.assertEqual(result["kept_without_cve"], [])

    def test_precision_counts_kept_without_cve(self):
        reports = [
            {"function": "formA", "keep": {"decision": "keep", "entry_role": "handler"}},
            {"function": "sub_other", "keep": {"decision": "keep", "entry_role": "handler_callee"}},
        ]
        result = truth_ac15.evaluate(reports, self.truth)
        self.assertEqual(result["kept"], 2)
        self.assertEqual(result["precision"], 0.5)
        self.assertEqual(result["kept_without_cve"], ["sub_other"])

    def test_render_contains_key_lines(self):
        reports = [{"function": "formA", "keep": {"decision": "keep", "entry_role": "handler"}}]
        text = truth_ac15.render(truth_ac15.evaluate(reports, self.truth))
        self.assertIn("CVE functions kept: 1/2", text)
        self.assertIn("recall", text)


if __name__ == "__main__":
    unittest.main()

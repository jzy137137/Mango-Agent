"""Synthetic tests for combined triage coverage and review metrics."""
import unittest

from agent_layer import triage_eval


class TestTriageEval(unittest.TestCase):
    def test_selection_coverage(self):
        selected = {
            '0x1': {'name': 'a', 'address': '0x1'},
            '0x2': {'name': 'b', 'address': '0x2'},
        }
        truth = [{'name': 'a', 'address': '0x1'}, {'name': 'c', 'address': '0x3'}]
        negatives = [{'name': 'b', 'address': '0x2'}]
        summary = triage_eval.selection_summary(selected, truth, negatives)
        self.assertEqual(summary['selected'], 2)
        self.assertEqual(summary['truth_selected'], 1)
        self.assertEqual(summary['truth_coverage'], 0.5)
        self.assertEqual(summary['negative_selected'], 1)

    def test_review_summary_counts_supported_and_negative_fp(self):
        review = {'results': [
            {'label': 'cmdi', 'review_status': 'supported'},
            {'label': 'overflow', 'review_status': 'insufficient_evidence'},
        ]}
        negative = {'results': [{'review_status': 'supported'}]}
        summary = triage_eval.review_summary(review, negative, [], [])
        self.assertEqual(summary['truth_supported'], 1)
        self.assertEqual(summary['truth_recall'], 0.5)
        self.assertEqual(summary['negative_supported'], 1)


if __name__ == '__main__':
    unittest.main()

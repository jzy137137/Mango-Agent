"""Synthetic tests for triage-selected batch evaluation."""
import unittest
from pathlib import Path

from agent_layer import triage_batch


class TestTriageBatch(unittest.TestCase):
    def test_parse_run_directory(self):
        self.assertEqual(triage_batch.parse_run_dir('Run directory: C:/runs/triage\n'),
                         Path('C:/runs/triage'))

    def test_summary_tracks_selected_truth_and_negative_fp(self):
        truth = [{'name': 'a', 'address': '0x1'}, {'name': 'b', 'address': '0x2'}]
        negatives = [{'name': 'c', 'address': '0x3'}]
        results = [
            {'case': 'a', 'address': '0x1', 'review_status': 'supported', 'round': 2},
            {'case': 'b', 'address': '0x2', 'review_status': 'insufficient_evidence', 'round': 3},
            {'case': 'c', 'address': '0x3', 'review_status': 'supported', 'round': 4},
        ]
        summary = triage_batch.summarize(results, truth, negatives)
        self.assertEqual(summary['selected'], 3)
        self.assertEqual(summary['selected_truth'], 2)
        self.assertEqual(summary['supported_truth'], 1)
        self.assertEqual(summary['selected_negative'], 1)
        self.assertEqual(summary['supported_negative'], 1)


if __name__ == '__main__':
    unittest.main()

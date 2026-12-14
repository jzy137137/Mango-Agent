"""Synthetic tests for the full 35-CVE evaluator."""
import unittest
from pathlib import Path

from agent_layer import cve35_eval


class TestCve35Eval(unittest.TestCase):
    def test_parse_run_directory(self):
        self.assertEqual(cve35_eval.parse_run_dir('Run directory: C:/runs/x\n'),
                         Path('C:/runs/x'))

    def test_summary_by_label_and_total(self):
        results = [
            {'label': 'cmdi', 'review_status': 'supported', 'seconds': 10, 'tool_calls': 8},
            {'label': 'cmdi', 'review_status': 'insufficient_evidence',
             'seconds': 20, 'tool_calls': 12},
            {'label': 'overflow', 'review_status': 'supported', 'seconds': 30, 'tool_calls': 15},
        ]
        summary = cve35_eval.summarize(results)
        self.assertEqual(summary['cmdi']['supported'], 1)
        self.assertEqual(summary['overflow']['supported'], 1)
        self.assertEqual(summary['all']['recall'], 0.6667)
        self.assertEqual(summary['cmdi']['avg_seconds'], 15.0)


if __name__ == '__main__':
    unittest.main()

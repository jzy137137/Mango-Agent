"""Synthetic tests for the rule baseline harness."""
import unittest
from pathlib import Path

from agent_layer import rule_eval


class TestRuleEval(unittest.TestCase):
    def test_parse_run_directory(self):
        self.assertEqual(rule_eval.parse_run_dir('Run directory: C:/runs/study-1\n'),
                         Path('C:/runs/study-1'))

    def test_summary_counts_keep_and_cost(self):
        results = [
            {'label': 'cmdi', 'kept': True, 'tool_calls': 64, 'model_requests': 0,
             'seconds': 10},
            {'label': 'cmdi', 'kept': False, 'tool_calls': 40, 'model_requests': 0,
             'seconds': 8},
            {'label': 'negative', 'kept': True, 'tool_calls': 20, 'model_requests': 0,
             'seconds': 5},
        ]
        summary = rule_eval.summarize(results)
        self.assertEqual(summary['cmdi']['runs'], 2)
        self.assertEqual(summary['cmdi']['kept'], 1)
        self.assertEqual(summary['cmdi']['avg_tool_calls'], 52.0)
        self.assertEqual(summary['negative']['kept'], 1)


if __name__ == '__main__':
    unittest.main()

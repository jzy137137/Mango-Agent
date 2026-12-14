"""Synthetic tests for the objective pilot harness."""
import unittest
from pathlib import Path

from agent_layer import objective_eval


class TestObjectiveEval(unittest.TestCase):
    def test_parse_last_run_directory(self):
        output = ('Run directory: C:/runs/one\n'
                  'Run directory: C:/runs/two\nStatus: completed\n')
        self.assertEqual(objective_eval.parse_run_dir(output), Path('C:/runs/two'))
        self.assertIsNone(objective_eval.parse_run_dir('no run here'))

    def test_summarize_groups_by_objective(self):
        results = [
            {'objective': 'fast', 'label': 'cmdi', 'review_status': 'supported',
             'round': 2, 'tool_calls': 5, 'seconds': 10},
            {'objective': 'fast', 'label': 'negative', 'review_status': 'insufficient_evidence',
             'round': 3, 'tool_calls': 6, 'seconds': 12},
            {'objective': 'accurate', 'label': 'cmdi', 'review_status': 'insufficient_evidence',
             'round': 7, 'tool_calls': 20, 'seconds': 30},
        ]
        summary = objective_eval.summarize(results)
        self.assertEqual(summary['fast']['runs'], 2)
        self.assertEqual(summary['fast']['cmdi_supported'], 1)
        self.assertEqual(summary['fast']['negative_supported'], 0)
        self.assertEqual(summary['fast']['avg_rounds'], 2.5)
        self.assertEqual(summary['accurate']['cmdi_supported'], 0)
        self.assertEqual(summary['accurate']['avg_tool_calls'], 20.0)


if __name__ == '__main__':
    unittest.main()

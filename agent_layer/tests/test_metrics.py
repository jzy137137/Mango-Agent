"""Synthetic tests for agent run metrics."""
import unittest

from agent_layer import metrics


class TestMetrics(unittest.TestCase):
    def test_summary_counts_time_and_failures(self):
        state = {
            'mode': 'api', 'started_at': 100.0, 'round': 3, 'tool_calls': 5,
            'evidence': [
                {'ok': True, 'finished_at': 102.5},
                {'ok': False, 'finished_at': 104.0},
                {'ok': True, 'time': 103.0},
            ],
        }
        result = metrics.summarize(state, now=110.0)
        self.assertEqual(result['elapsed_seconds'], 10.0)
        self.assertEqual(result['time_to_first_evidence_seconds'], 2.5)
        self.assertEqual(result['tool_calls'], 5)
        self.assertEqual(result['failed_tool_calls'], 1)
        self.assertEqual(result['human_interventions'], 0)

    def test_handoff_marks_one_human_intervention(self):
        result = metrics.summarize({'mode': 'handoff', 'evidence': []}, now=10.0)
        self.assertEqual(result['human_interventions'], 1)
        self.assertIsNone(result['time_to_first_evidence_seconds'])

"""Tests for the static Agent evaluation runner helpers."""
import unittest

from tools import run_agent_eval as runner


class TestAgentEvalRunner(unittest.TestCase):
    def test_state_summary_tracks_target_and_complete(self):
        state = {
            'status': 'completed', 'round': 3, 'tool_calls': 4,
            'metrics': {'elapsed_seconds': 12.5},
            'evidence': [
                {'tool': 'plugin.fwmap.run', 'evidence_class': 'tool_reported'},
                {'tool': 'extract_chains', 'evidence_class': 'local_evidence'},
            ],
            'review': {
                'status': 'supported',
                'findings': [{'address': '0xb04d4', 'status': 'supported'}],
                'summary': 'ok',
            },
        }
        row = runner._state_summary(state, {'address': '0xb04d4'})
        self.assertTrue(row['target_supported'])
        self.assertTrue(row['complete_called'])
        self.assertEqual(row['evidence_classes'],
                         {'local_evidence': 1, 'tool_reported': 1})
        self.assertEqual(row['target_findings'], [('0xb04d4', 'supported')])
        self.assertEqual(row['elapsed_seconds'], 12.5)

    def test_negative_target_is_not_supported(self):
        state = {
            'status': 'completed', 'round': 2, 'tool_calls': 1,
            'metrics': {},
            'evidence': [{'tool': 'extract_chains', 'evidence_class': 'local_evidence'}],
            'review': {'status': 'insufficient_evidence',
                       'findings': [{'address': '0x4478c', 'status': 'insufficient_evidence'}]},
        }
        row = runner._state_summary(state, {'address': '0x4478c'})
        self.assertFalse(row['target_supported'])
        self.assertFalse(row['complete_called'])
        self.assertEqual(row['review'], 'insufficient_evidence')


if __name__ == '__main__':
    unittest.main()

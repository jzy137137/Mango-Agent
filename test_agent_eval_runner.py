"""Tests for the static Agent evaluation runner helpers."""
import unittest

from tools import run_agent_eval as runner


class TestAgentEvalRunner(unittest.TestCase):
    def test_loop_allowlist_keeps_full_local_toolset(self):
        tools = runner.loop_tool_allowlist()
        for name in ('plugin.fwmap.run', 'function_by_name', 'function_at',
                     'decompile', 'extract_chains', 'entry_role', 'classify_source',
                     'backward_slices', 'flow_chains'):
            self.assertIn(name, tools)

    def test_complete_allowlist_is_triage_only(self):
        self.assertEqual(runner.complete_tool_allowlist(), ['plugin.fwmap.triage'])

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

    def test_state_summary_recognizes_triage_as_complete(self):
        state = {
            'status': 'completed', 'round': 2, 'tool_calls': 1,
            'metrics': {'elapsed_seconds': 600.0},
            'evidence': [{'tool': 'plugin.fwmap.triage',
                          'evidence_class': 'external_report'}],
            'review': {'status': 'supported',
                       'findings': [{'address': '0xb04d4', 'status': 'supported'}],
                       'summary': 'fwmap kept formSetIptv'},
        }
        row = runner._state_summary(state, {'name': 'formSetIptv', 'address': '0xb04d4'})
        self.assertTrue(row['complete_called'])
        self.assertTrue(row['triage_called'])
        self.assertTrue(row['target_supported'])
        self.assertEqual(row['evidence_classes'], {'external_report': 1})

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

    def test_helper_target_is_attributed_through_truth_handler(self):
        state = {
            'status': 'completed', 'round': 4, 'tool_calls': 6,
            'metrics': {'elapsed_seconds': 12.0},
            'evidence': [{'tool': 'extract_chains', 'evidence_class': 'local_evidence'}],
            'review': {
                'status': 'supported',
                'findings': [{'address': '0x468f10', 'status': 'supported'}],
                'summary': 'handler formSetMacFilterCfg reaches sub_46A2AC overflow',
            },
        }
        row = runner._state_summary(state, {
            'name': 'sub_46A2AC', 'address': '0x46a2ac',
            'handler_address': '0x468f10'})
        self.assertFalse(row['target_supported'])
        self.assertTrue(row['target_attributed'])
        self.assertEqual(row['supported_addresses'], ['0x468f10'])


if __name__ == '__main__':
    unittest.main()

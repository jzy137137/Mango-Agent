"""Tests for the lightweight tool-discovery Agent mode (no IDA / no chain guard)."""
import json
import tempfile
import unittest
from pathlib import Path

import agent
from agent_layer import gate


class TestToolDiscoveryMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {'max_rounds': 2, 'max_tool_calls': 4, 'max_evidence_chars': 6000}
        self.run_dir = Path(self.tmp.name) / 'run'

    def _start(self, **kwargs):
        return agent.start_tool_discovery('find a tool for firmware rootfs audit',
                                          self.config, run_dir=self.run_dir, **kwargs)

    def test_state_is_lightweight_and_plugin_only(self):
        run_dir, state, runtime = self._start()
        self.assertEqual(state['analysis_kind'], 'tool_discovery')
        self.assertFalse(state['stability_guard'])
        self.assertFalse(state['allow_online_tools'])
        self.assertEqual(state['task']['workflow'], 'tool_discovery')
        self.assertEqual(state['bound_binary'], None)
        self.assertTrue(state['tool_allowlist'])
        self.assertTrue(all(name.startswith('plugin.') for name in state['tool_allowlist']))
        self.assertFalse(hasattr(runtime, 'rpc'))
        self.assertTrue((run_dir / 'state.json').is_file())

    def test_prompt_is_tool_discovery_not_vulnerability_guard(self):
        _, state, _ = self._start()
        packet = agent.request_packet(state, self.config)
        instructions = packet['instructions']
        self.assertIn('tool-discovery agent', instructions)
        self.assertIn('NOT a vulnerability review', instructions)
        self.assertNotIn('Stability guard:', instructions)
        self.assertNotIn('candidate_queue', instructions)
        self.assertIn('plugin.toolsearch.search', instructions)
        self.assertIn('online_not_allowed', instructions)

    def test_online_blocked_by_default_and_allowed_only_with_flag(self):
        _, state, runtime = self._start()
        online = {'tool': 'plugin.toolsearch.search',
                  'args': {'query': 'firmware unpacking', 'online': True}}
        rejection = gate.check_request(state, online, runtime, self.config)
        self.assertEqual(rejection['reason'], 'online_not_allowed')
        offline = gate.check_request(
            state, {'tool': 'plugin.toolsearch.search',
                    'args': {'query': 'firmware unpacking', 'online': False}},
            runtime, self.config)
        self.assertIsNone(offline)
        fetch = gate.check_request(
            state, {'tool': 'plugin.toolsearch.fetch', 'args': {'url': 'https://example.org/x'}},
            runtime, self.config)
        self.assertEqual(fetch['reason'], 'online_not_allowed')
        _, allowed_state, allowed_runtime = agent.start_tool_discovery(
            'find a tool', self.config, run_dir=Path(self.tmp.name) / 'run-online',
            allow_online=True)
        allowed = gate.check_request(allowed_state, online, allowed_runtime, self.config)
        self.assertIsNone(allowed)
        self.assertIn('explicitly allowed', agent.request_packet(allowed_state, self.config)['instructions'])

    def test_allowlist_cannot_include_ida_tools(self):
        with self.assertRaises(ValueError):
            self._start(allowlist='decompile,plugin.toolsearch.search')
        with self.assertRaises(ValueError):
            self._start(allowlist='plugin.toolsearch.search,not-a-plugin')
        _, state, _ = self._start(allowlist='plugin.toolsearch.search')
        self.assertEqual(state['tool_allowlist'], ['plugin.toolsearch.search'])
        instructions = agent.request_packet(state, self.config)['instructions']
        self.assertNotIn('plugin.fwmap', instructions)
        self.assertNotIn('plugin.binwalk', instructions)

    def test_offline_search_runs_without_ida_and_report_has_recommendations(self):
        run_dir, state, runtime = self._start(allowlist='plugin.toolsearch.search')
        agent.run_requests(state, [{'tool': 'plugin.toolsearch.search',
                                    'args': {'query': 'firmware unpacking', 'online': False},
                                    'reason': 'test'}], runtime, self.config)
        self.assertEqual(len(state['evidence']), 1)
        self.assertTrue(state['evidence'][0]['ok'])
        decision = {'action': 'finish', 'status': 'insufficient_evidence',
                    'summary': '推荐 firmware-auditor，未做漏洞确认',
                    'evidence': [{'id': 'E0001', 'claim': '本地索引命中 firmware-auditor'}],
                    'missing_evidence': [], 'next_steps': ['人工确认'],
                    'tool_recommendations': [{'tool': 'firmware-auditor', 'used': False,
                                              'why': 'rootfs static audit'}]}
        agent.validate_finish(decision, state)
        state['review'] = decision
        state['status'] = 'completed'
        state['metrics'] = agent.agent_metrics.summarize(state)
        agent.persist(run_dir, state, self.config)
        report = (run_dir / 'report.md').read_text(encoding='utf-8')
        self.assertIn('工具发现与推荐', report)
        self.assertIn('## 工具推荐', report)
        self.assertIn('firmware-auditor', report)

    def test_finish_rejects_supported_and_accepts_recommendations_only_list(self):
        _, state, runtime = self._start(allowlist='plugin.toolsearch.search')
        base = {'action': 'finish', 'evidence': [{'id': 'E0001', 'claim': 'x'}],
                'missing_evidence': [], 'next_steps': []}
        agent.run_requests(state, [{'tool': 'plugin.toolsearch.search',
                                    'args': {'query': 'firmware unpacking', 'online': False},
                                    'reason': 'test'}], runtime, self.config)
        supported = dict(base, status='supported', summary='x')
        with self.assertRaises(ValueError):
            agent.validate_finish(supported, state)
        with self.assertRaises(ValueError):
            agent.validate_finish(dict(base, status='insufficient_evidence', summary='x',
                                       tool_recommendations='not-a-list'), state)
        good = dict(base, status='insufficient_evidence', summary='x',
                    tool_recommendations=[{'tool': 'firmware-auditor', 'used': False, 'why': 'w'}])
        agent.validate_finish(good, state)


if __name__ == '__main__':
    unittest.main()

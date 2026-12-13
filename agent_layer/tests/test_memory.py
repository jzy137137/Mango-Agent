"""Cross-run memory checks. All observations here are synthetic."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
from agent_layer import memory as agent_memory


class FakeIDA:
    def __init__(self, results=None):
        self.calls = []
        self.results = results or {}
        self.plugins = None
        self.mango = None
        self.expected_sha256 = None

    def metadata(self):
        return {'sha256': 'synthetic'}

    def execute(self, tool, args):
        self.calls.append((tool, args))
        return self.results.get(tool, {'address': '0x2000', 'name': 'synthetic'})


def make_state(evidence=()):
    return {'mode': 'api-SYNTHETIC', 'status': 'pending_model', 'binary_sha256': 'synthetic',
            'round': 0, 'seen': [], 'tool_calls': 0, 'evidence': list(evidence)}


class TestMemory(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=agent.ROOT)
        self.config = {'agent_memory_dir': self.folder.name}

    def tearDown(self):
        self.folder.cleanup()

    def test_remember_merges_runs_and_hint_reports_facts(self):
        state = make_state([
            {'id': 'E0001', 'ok': True, 'tool': 'decompile', 'args': {'address': '0x1000'}},
            {'id': 'E0002', 'ok': False, 'tool': 'strings', 'args': {'query': 'system'}}])
        state['protocol_feedback'] = [{'error': 'gate_rejected', 'reason': 'address_not_observed'}]
        state['review'] = {'status': 'insufficient_evidence'}
        self.assertIsNotNone(agent_memory.remember(state, self.config))
        self.assertTrue(state['memory_recorded'])
        text = agent_memory.hint(state, self.config)
        self.assertIn('此前运行 1 次', text)
        self.assertIn('decompile×1', text)
        self.assertIn('strings×1', text)
        self.assertIn('address_not_observed×1', text)
        self.assertIn('上次结论：insufficient_evidence', text)
        second = make_state([{'id': 'E0001', 'ok': True, 'tool': 'decompile', 'args': {'address': '0x1000'}}])
        agent_memory.remember(second, self.config)
        record = agent_memory.load(self.config, 'binaries')['synthetic']
        self.assertEqual(record['runs'], 2)
        self.assertEqual(record['tools']['decompile']['ok'], 2)

    def test_remember_is_idempotent_within_one_run(self):
        state = make_state()
        agent_memory.remember(state, self.config)
        agent_memory.remember(state, self.config)
        self.assertEqual(agent_memory.load(self.config, 'binaries')['synthetic']['runs'], 1)

    def test_hint_is_empty_without_record_or_when_disabled(self):
        state = make_state()
        self.assertEqual(agent_memory.hint(state, self.config), '')
        agent_memory.remember(state, self.config)
        self.assertEqual(agent_memory.hint(state, {'agent_memory_hints': False}), '')
        self.assertEqual(agent_memory.hint({'binary_sha256': ''}, self.config), '')

    def test_memory_write_failure_never_breaks_a_run(self):
        blocked = Path(self.folder.name) / 'not-a-directory'
        blocked.write_text('x', encoding='utf-8')
        state = make_state()
        self.assertIsNone(agent_memory.remember(state, {'agent_memory_dir': str(blocked)}))
        self.assertEqual(agent_memory.hint(state, {'agent_memory_dir': str(blocked)}), '')

    def test_run_loop_records_tools_and_gate_reasons(self):
        ida = FakeIDA({'function_by_name': {'address': '0x1000', 'name': 'system'}})
        state = make_state()
        config = {'max_rounds': 1, 'max_tool_calls': 5, 'max_evidence_chars': 2000,
                  'agent_gate': True, 'agent_gate_retries': 1,
                  'agent_memory_dir': self.folder.name}
        first = {'action': 'tools', 'requests': [{'tool': 'decompile', 'args': {'address': '0xdead'}}]}
        second = {'action': 'tools', 'requests': [{'tool': 'function_by_name', 'args': {'name': 'system'}}]}
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, \
                patch.object(agent, 'model_decision', side_effect=[first, second]):
            agent.run_loop(Path(folder), state, ida, config)
        record = agent_memory.load(config, 'binaries')['synthetic']
        self.assertEqual(record['runs'], 1)
        self.assertEqual(record['tools']['function_by_name']['ok'], 1)
        self.assertEqual(record['gate']['address_not_observed'], 1)
        self.assertIn('function_by_name×1', agent_memory.hint(state, config))

    def test_request_packet_carries_the_hint(self):
        state = make_state([{'id': 'E0001', 'ok': True, 'tool': 'decompile', 'args': {'address': '0x1000'}}])
        config = {'max_rounds': 3, 'max_tool_calls': 5, 'max_evidence_chars': 2000,
                  'agent_memory_dir': self.folder.name}
        agent_memory.remember(state, config)
        packet = agent.request_packet(state, config)
        self.assertIn('decompile×1', packet['past_runs'])


if __name__ == '__main__':
    unittest.main()

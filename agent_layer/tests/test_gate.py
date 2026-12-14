"""Agent gate regression checks. All observations here are synthetic."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
from agent_layer import gate as agent_gate


class FakeIDA:
    """Minimal stand-in for agent.IDA: records calls, returns synthetic results."""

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


class TestGateChecks(unittest.TestCase):
    def setUp(self):
        self.ida = FakeIDA()
        self.config = {'max_tool_calls': 5, 'agent_gate': True}

    def test_unobserved_address_is_rejected(self):
        state = make_state()
        rejection = agent_gate.check_request(state, {'tool': 'decompile', 'args': {'address': '0xdead'}},
                                             self.ida, self.config)
        self.assertEqual(rejection['reason'], 'address_not_observed')

    def test_observed_address_is_allowed(self):
        state = make_state([{'id': 'E0001', 'ok': True, 'tool': 'function_by_name',
                             'args': {'name': 'system'}, 'result': {'address': '0x1000'}}])
        self.assertIsNone(agent_gate.check_request(state, {'tool': 'decompile', 'args': {'address': '0x1000'}},
                                                   self.ida, self.config))

    def test_task_scope_address_is_allowed(self):
        state = make_state()
        state['candidate'] = {'sink': {'ins_addr': '0x451a8'}}
        self.assertIsNone(agent_gate.check_request(state, {'tool': 'callers', 'args': {'address': '0x451a8'}},
                                                   self.ida, self.config))

    def test_batch_candidate_references_are_in_scope(self):
        state = make_state()
        state['batch_candidate'] = True
        state['candidate'] = {
            'function': {'address': '0x2000'},
            'references': [{'address': '0x2010', 'sink_address': '0x1000'}]}
        for target in ('0x2000', '0x2010', '0x1000'):
            self.assertIsNone(agent_gate.check_request(
                state, {'tool': 'xrefs', 'args': {'address': target}}, self.ida, self.config))
        rejection = agent_gate.check_request(
            state, {'tool': 'xrefs', 'args': {'address': '0xdead'}}, self.ida, self.config)
        self.assertEqual(rejection['reason'], 'address_not_observed')

    def test_unknown_tool_is_rejected(self):
        state = make_state()
        rejection = agent_gate.check_request(state, {'tool': 'rename_function', 'args': {'address': '0x1000'}},
                                             self.ida, self.config)
        self.assertEqual(rejection['reason'], 'tool_not_allowed')

    def test_explicit_allowlist_narrows_tools(self):
        state = make_state()
        state['tool_allowlist'] = ['decompile']
        rejection = agent_gate.check_request(state, {'tool': 'strings', 'args': {'query': 'system'}},
                                             self.ida, self.config)
        self.assertEqual(rejection['reason'], 'tool_not_allowed')

    def test_duplicate_request_is_rejected(self):
        state = make_state([{'id': 'E0001', 'ok': True, 'tool': 'function_by_name',
                             'args': {'name': 'system'}, 'result': {'address': '0x1000'}}])
        state['seen'] = ['["decompile", {"address": "0x1000"}]']
        rejection = agent_gate.check_request(state, {'tool': 'decompile', 'args': {'address': '0x1000'}},
                                             self.ida, self.config)
        self.assertEqual(rejection['reason'], 'duplicate_request')

    def test_all_rejected_raises_with_reasons(self):
        state = make_state()
        with self.assertRaises(agent_gate.GateRejected) as caught:
            agent_gate.enforce(state, [{'tool': 'decompile', 'args': {'address': '0xdead'}}],
                               self.ida, self.config)
        self.assertEqual(caught.exception.feedback()[0]['reason'], 'address_not_observed')

    def test_partial_rejection_skips_only_the_bad_request(self):
        state = make_state([{'id': 'E0001', 'ok': True, 'tool': 'function_by_name',
                             'args': {'name': 'system'}, 'result': {'address': '0x1000'}}])
        rejected = agent_gate.enforce(state, [
            {'tool': 'decompile', 'args': {'address': '0xdead'}},
            {'tool': 'decompile', 'args': {'address': '0x1000'}}], self.ida, self.config)
        self.assertEqual([index for index, _ in rejected], [0])
        agent.run_requests(state, [
            {'tool': 'decompile', 'args': {'address': '0xdead'}},
            {'tool': 'decompile', 'args': {'address': '0x1000'}}], self.ida, self.config)
        self.assertEqual(self.ida.calls, [('decompile', {'address': '0x1000'})])

    def test_gate_can_be_disabled(self):
        state = make_state()
        self.assertEqual(agent_gate.enforce(state, [{'tool': 'decompile', 'args': {'address': '0xdead'}}],
                                           self.ida, {'agent_gate': False}), [])


class TestGateRetry(unittest.TestCase):
    def test_rejected_round_is_retried_once_with_reason(self):
        ida = FakeIDA({'function_by_name': {'address': '0x1000', 'name': 'system'}})
        state = make_state()
        config = {'max_rounds': 1, 'max_tool_calls': 5, 'max_evidence_chars': 2000,
                  'agent_gate': True, 'agent_gate_retries': 1}
        first = {'action': 'tools', 'requests': [{'tool': 'decompile', 'args': {'address': '0xdead'},
                                                  'reason': 'synthetic guess'}]}
        second = {'action': 'tools', 'requests': [{'tool': 'function_by_name', 'args': {'name': 'system'},
                                                   'reason': 'synthetic corrected'}]}
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, \
                patch.object(agent, 'model_decision', side_effect=[first, second]) as model:
            agent.run_loop(Path(folder), state, ida, config)
        self.assertEqual(model.call_count, 2)
        self.assertEqual(ida.calls, [('function_by_name', {'name': 'system'})])
        self.assertFalse(state['gate_blocked'])
        self.assertEqual(state['gate_retries'], 1)
        self.assertTrue(any(item.get('reason') == 'address_not_observed'
                            for item in state['protocol_feedback']))
        self.assertEqual(state['round'], 1)
        self.assertEqual(state['last_decision'], second)

    def test_second_rejection_gives_up_the_round(self):
        ida = FakeIDA()
        state = make_state()
        config = {'max_rounds': 1, 'max_tool_calls': 5, 'max_evidence_chars': 2000,
                  'agent_gate': True, 'agent_gate_retries': 1}
        bad = {'action': 'tools', 'requests': [{'tool': 'decompile', 'args': {'address': '0xdead'}}]}
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, \
                patch.object(agent, 'model_decision', side_effect=[bad, bad]) as model:
            agent.run_loop(Path(folder), state, ida, config)
        self.assertEqual(model.call_count, 2)
        self.assertEqual(ida.calls, [])
        self.assertTrue(state['gate_blocked'])
        self.assertEqual(state['status'], 'budget_exhausted')

    def test_retry_invalid_finish_records_rejected_finish(self):
        ida = FakeIDA()
        state = make_state()
        config = {'max_rounds': 1, 'max_tool_calls': 5, 'max_evidence_chars': 2000,
                  'agent_gate': True, 'agent_gate_retries': 1}
        first = {'action': 'tools', 'requests': [{'tool': 'decompile', 'args': {'address': '0xdead'}}]}
        second = {'action': 'finish', 'status': 'supported', 'summary': 'synthetic',
                  'evidence': [{'id': 'E9999', 'claim': 'not observed'}],
                  'missing_evidence': [], 'next_steps': []}
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, \
                patch.object(agent, 'model_decision', side_effect=[first, second]):
            agent.run_loop(Path(folder), state, ida, config)
        self.assertEqual(state['rejected_finish']['decision'], second)
        self.assertIn('Invalid or unobserved', state['rejected_finish']['validation_error'])


class TestTrajectory(unittest.TestCase):
    def test_trajectory_marks_who_decided_each_step(self):
        ida = FakeIDA({'function_by_name': {'address': '0x1000', 'name': 'system'}})
        state = make_state()
        config = {'max_rounds': 1, 'max_tool_calls': 5, 'max_evidence_chars': 2000,
                  'agent_gate': True, 'agent_gate_retries': 1}
        first = {'action': 'tools', 'requests': [{'tool': 'decompile', 'args': {'address': '0xdead'}}]}
        second = {'action': 'tools', 'requests': [{'tool': 'function_by_name', 'args': {'name': 'system'}}]}
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, \
                patch.object(agent, 'model_decision', side_effect=[first, second]):
            agent.run_loop(Path(folder), state, ida, config)
            text = (Path(folder) / 'report.md').read_text(encoding='utf-8')
            report = agent.read_json(Path(folder) / 'report.json')
        steps = [(item['actor'], item['action']) for item in state['trajectory']]
        self.assertEqual(steps, [('model', 'propose'), ('gate', 'rejected'),
                                 ('model', 'retry'), ('program', 'executed')])
        self.assertIn('## 决策轨迹', text)
        self.assertIn('闸门', text)
        self.assertIn('address_not_observed', text)
        self.assertEqual(len(report['trajectory']), 4)

    def test_clean_finish_is_recorded_as_model_then_program(self):
        ida = FakeIDA()
        state = make_state()
        config = {'max_rounds': 1, 'max_tool_calls': 5, 'max_evidence_chars': 2000}
        finish = {'action': 'finish', 'status': 'insufficient_evidence', 'summary': 'synthetic',
                  'evidence': [], 'missing_evidence': ['code'], 'next_steps': []}
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, \
                patch.object(agent, 'model_decision', return_value=finish):
            agent.run_loop(Path(folder), state, ida, config)
        self.assertEqual([(item['actor'], item['action']) for item in state['trajectory']],
                         [('model', 'propose'), ('program', 'accepted_finish')])
        self.assertEqual(state['status'], 'completed')

    def test_rejected_finish_is_recorded_as_program_rejection(self):
        ida = FakeIDA()
        state = make_state()
        config = {'max_rounds': 1, 'max_tool_calls': 5, 'max_evidence_chars': 2000}
        finish = {'action': 'finish', 'status': 'supported', 'summary': 'synthetic',
                  'evidence': [{'id': 'E9999', 'claim': 'not observed'}],
                  'missing_evidence': [], 'next_steps': []}
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, \
                patch.object(agent, 'model_decision', return_value=finish):
            agent.run_loop(Path(folder), state, ida, config)
        self.assertEqual(state['trajectory'][-1]['actor'], 'program')
        self.assertEqual(state['trajectory'][-1]['action'], 'rejected_decision')
        self.assertIn('rejected_finish', state)


class TestHandoff(unittest.TestCase):
    def test_all_rejected_handoff_records_feedback(self):
        ida = FakeIDA()
        state = make_state()
        config = {'max_tool_calls': 5, 'agent_gate': True}
        decision = {'action': 'tools',
                    'requests': [{'tool': 'decompile', 'args': {'address': '0xdead'}}]}
        rejected = agent.apply_handoff(state, decision, ida, config)
        self.assertIsNotNone(rejected)
        self.assertTrue(state['gate_blocked'])
        self.assertEqual(state['protocol_feedback'][-1]['reason'], 'address_not_observed')
        self.assertEqual([(entry['actor'], entry['action']) for entry in state['trajectory']],
                         [('model', 'propose'), ('gate', 'rejected')])
        self.assertEqual(state['round'], 1)

    def test_valid_handoff_finish_completes(self):
        ida = FakeIDA()
        state = make_state()
        config = {'max_tool_calls': 5, 'agent_gate': True}
        decision = {'action': 'finish', 'status': 'insufficient_evidence',
                    'summary': 'synthetic', 'evidence': [],
                    'missing_evidence': [], 'next_steps': []}
        self.assertIsNone(agent.apply_handoff(state, decision, ida, config))
        self.assertEqual(state['status'], 'completed')


class TestScope(unittest.TestCase):
    def setUp(self):
        self.ida = FakeIDA()
        self.config = {'max_rounds': 3, 'max_tool_calls': 5, 'max_evidence_chars': 2000}

    def test_allowlist_accepts_csv_and_rejects_unknown(self):
        self.assertEqual(agent_gate.normalize_allowlist('decompile, xrefs ,decompile'),
                         ['decompile', 'xrefs'])
        with self.assertRaises(ValueError):
            agent_gate.normalize_allowlist('decompile,rename_function')
        with self.assertRaises(ValueError):
            agent_gate.normalize_allowlist('')

    def test_scope_addresses_are_validated(self):
        self.assertEqual(agent_gate.normalize_addresses('0x451a8, 0x1000'), ['0x451a8', '0x1000'])
        for bad in ('-0x1', 'nope', ''):
            with self.assertRaises(ValueError):
                agent_gate.normalize_addresses(bad)

    def test_empty_route_scope_is_allowed(self):
        state = make_state()
        agent_gate.apply_scope(state, addresses=[])
        self.assertEqual(state['scope_addresses'], [])
        with self.assertRaises(ValueError):
            agent_gate.normalize_addresses([])

    def test_applied_scope_narrows_tools_and_allows_scope_address(self):
        state = make_state()
        agent_gate.apply_scope(state, allowlist='decompile', addresses='0x451a8')
        self.assertEqual(state['tool_allowlist'], ['decompile'])
        self.assertEqual(state['scope_addresses'], ['0x451a8'])
        self.assertIsNone(agent_gate.check_request(state, {'tool': 'decompile', 'args': {'address': '0x451a8'}},
                                                   self.ida, self.config))
        rejection = agent_gate.check_request(state, {'tool': 'xrefs', 'args': {'address': '0x451a8'}},
                                             self.ida, self.config)
        self.assertEqual(rejection['reason'], 'tool_not_allowed')

    def test_request_packet_tells_the_model_about_the_scope(self):
        state = make_state()
        agent_gate.apply_scope(state, allowlist=['decompile'], addresses=['0x451a8'])
        packet = agent.request_packet(state, self.config)
        self.assertIn('This run only allows these tools: decompile', packet['instructions'])
        self.assertIn('Task scope addresses', packet['instructions'])
        self.assertIn('0x451a8', packet['instructions'])

    def test_applying_scope_again_is_not_rejected_by_the_previous_allowlist(self):
        state = make_state()
        agent_gate.apply_scope(state, allowlist=['decompile'])
        agent_gate.apply_scope(state, allowlist=['xrefs', 'decompile'])
        self.assertEqual(state['tool_allowlist'], ['xrefs', 'decompile'])
        agent_gate.apply_scope(state, allowlist='callers')
        self.assertEqual(state['tool_allowlist'], ['callers'])
        with self.assertRaises(ValueError):
            agent_gate.apply_scope(state, allowlist='rename_function')

    def test_report_shows_the_scope(self):
        state = make_state()
        state['review'] = {'status': 'insufficient_evidence'}
        agent_gate.apply_scope(state, allowlist=['decompile'], addresses=['0x451a8'])
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            agent.report(Path(folder), state)
            text = (Path(folder) / 'report.md').read_text(encoding='utf-8')
        self.assertIn('## 本次范围', text)
        self.assertIn('允许工具：decompile', text)
        self.assertIn('任务范围地址：0x451a8', text)


if __name__ == '__main__':
    unittest.main()

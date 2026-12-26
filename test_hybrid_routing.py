import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import agent


class HybridRoutingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.local_path = root / 'local.json'
        self.online_path = root / 'online.json'
        self.local_path.write_text(json.dumps({
            'llm_model': 'local-test', 'max_rounds': 9, 'max_tool_calls': 20,
            'local_model': False, 'local_prompt': False,
        }), encoding='utf-8')
        self.online_path.write_text(json.dumps({
            'llm_model': 'online-test', 'max_rounds': 8, 'max_tool_calls': 24,
            'local_model': True, 'local_prompt': True,
        }), encoding='utf-8')
        self.config = {
            'hybrid': {
                'enabled': True,
                'local_config': str(self.local_path),
                'online_config': str(self.online_path),
                'local_max_rounds': 3,
                'local_max_tool_calls': 6,
                'online_max_rounds': 2,
                'online_max_tool_calls': 5,
                'accept_local_statuses': ['supported'],
            },
        }

    def tearDown(self):
        self.tmp.cleanup()

    def _state(self):
        return {'status': 'pending_model', 'round': 0, 'tool_calls': 0,
                'evidence': [], 'model_usage': [], 'protocol_feedback': []}

    def _usage(self, state, backend, tokens=12):
        state.setdefault('model_usage', []).append({
            'backend': backend, 'prompt_tokens': tokens - 2,
            'completion_tokens': 2, 'total_tokens': tokens,
            'usage_missing': False,
        })

    def test_configs_and_budget_override(self):
        local, online, budgets = agent._hybrid_configs(self.config)
        self.assertTrue(local['local_model'])
        self.assertTrue(local['local_prompt'])
        self.assertNotIn('local_model', online)
        self.assertNotIn('local_prompt', online)
        self.assertEqual(local['max_rounds'], 3)
        self.assertEqual(local['max_tool_calls'], 6)
        self.assertEqual(budgets['online_rounds'], 2)
        self.assertEqual(budgets['online_tools'], 5)
        self.assertFalse(agent._hybrid_configs({'hybrid': {'enabled': False}}))

    def test_repo_hybrid_preset_loads(self):
        cfg = json.loads((Path(agent.__file__).resolve().parent /
                          'config.ghidra.ac20.hybrid.json').read_text(encoding='utf-8-sig'))
        local, online, budgets = agent._hybrid_configs(cfg)
        self.assertTrue(local['local_model'])
        self.assertEqual(local['llm_model'], 'qwen2.5-7b-instruct')
        self.assertEqual(budgets, {'local_rounds': 6, 'local_tools': 16,
                                   'online_rounds': 4, 'online_tools': 12})
        self.assertNotIn('hybrid', online)

    def test_local_supported_is_accepted_without_online_call(self):
        calls = []

        def fake(run_dir, state, ida, cfg):
            calls.append(cfg['llm_model'])
            state['round'] += 1
            state['tool_calls'] += 2
            self._usage(state, state['model_backend'], 30)
            state['status'] = 'completed'
            state['review'] = {'status': 'supported', 'summary': 'ok',
                               'missing_evidence': []}

        state = self._state()
        with mock.patch.object(agent, 'run_loop', side_effect=fake):
            agent.run_hybrid_loop(None, state, None, self.config)
        self.assertEqual(calls, ['local-test'])
        self.assertFalse(state['hybrid']['escalated'])
        self.assertEqual(state['hybrid']['accepted_by'], 'local')
        self.assertEqual(state['hybrid']['final_status'], 'supported')
        self.assertEqual(state['hybrid']['phases'][0]['total_tokens'], 30)

    def test_local_insufficient_escalates_same_evidence_and_online_budget(self):
        calls = []

        def fake(run_dir, state, ida, cfg):
            calls.append((cfg['llm_model'], cfg['max_rounds'], cfg['max_tool_calls']))
            state['round'] += 1
            state['tool_calls'] += 1
            self._usage(state, state['model_backend'], 20)
            if cfg['llm_model'] == 'local-test':
                state['status'] = 'completed'
                state['review'] = {'status': 'insufficient_evidence',
                                   'summary': 'local gap', 'missing_evidence': ['x']}
            else:
                state['status'] = 'completed'
                state['review'] = {'status': 'supported', 'summary': 'online ok',
                                   'missing_evidence': []}

        state = self._state()
        state['evidence'] = [{'id': 'E1', 'ok': True}]
        with mock.patch.object(agent, 'run_loop', side_effect=fake):
            agent.run_hybrid_loop(None, state, None, self.config)
        self.assertEqual(calls, [('local-test', 3, 6), ('online-test', 1 + 2, 1 + 5)])
        self.assertTrue(state['hybrid']['escalated'])
        self.assertEqual(state['hybrid']['escalation_reason'], 'insufficient_evidence')
        self.assertEqual(state['hybrid']['accepted_by'], 'online')
        self.assertEqual(len(state['hybrid']['phases']), 2)
        self.assertEqual(state['evidence'], [{'id': 'E1', 'ok': True}])
        self.assertEqual(state['hybrid']['phases'][1]['total_tokens'], 20)

    def test_local_error_escalates(self):
        calls = []

        def fake(run_dir, state, ida, cfg):
            calls.append(cfg['llm_model'])
            if cfg['llm_model'] == 'local-test':
                raise RuntimeError('local server down')
            state['status'] = 'completed'
            state['review'] = {'status': 'supported', 'summary': 'online ok'}

        state = self._state()
        with mock.patch.object(agent, 'run_loop', side_effect=fake):
            agent.run_hybrid_loop(None, state, None, self.config)
        self.assertEqual(calls, ['local-test', 'online-test'])
        self.assertEqual(state['hybrid']['escalation_reason'], 'local_error')
        self.assertIn('RuntimeError', state['hybrid']['local_error'])
        self.assertEqual(state['hybrid']['accepted_by'], 'online')

    def test_local_budget_exhausted_escalates(self):
        def fake(run_dir, state, ida, cfg):
            if cfg['llm_model'] == 'local-test':
                state['status'] = 'budget_exhausted'
                state['review'] = {'status': 'insufficient_evidence', 'summary': 'budget'}
            else:
                state['status'] = 'completed'
                state['review'] = {'status': 'supported', 'summary': 'online ok'}

        state = self._state()
        with mock.patch.object(agent, 'run_loop', side_effect=fake):
            agent.run_hybrid_loop(None, state, None, self.config)
        self.assertEqual(state['hybrid']['escalation_reason'], 'budget_exhausted')
        self.assertEqual(state['hybrid']['accepted_by'], 'online')


if __name__ == '__main__':
    unittest.main()

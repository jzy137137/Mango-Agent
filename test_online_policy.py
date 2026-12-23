import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
from agent_layer import gate, online_policy


class OnlinePolicyTest(unittest.TestCase):
    def test_defaults_and_effective_caps(self):
        self.assertEqual(online_policy.caps_from(),
                         {'online_max_searches': 2, 'online_max_fetches': 2,
                          'online_max_queries': 2, 'online_max_results': 8})
        caps = online_policy.caps_from({'online_max_searches': 5},
                                       {'online_max_searches': 3, 'online_max_fetches': 4})
        self.assertEqual(caps['online_max_searches'], 5)
        self.assertEqual(caps['online_max_fetches'], 4)

    def test_counts_search_fetch_cards_and_cost_proxy(self):
        state = {'evidence': [
            {'tool': 'plugin.toolsearch.search', 'args': {'online': True, 'max_queries': 2}},
            {'tool': 'plugin.toolsearch.search', 'args': {'online': False}},
            {'tool': 'plugin.toolsearch.fetch', 'args': {'url': 'https://x'}},
            {'tool': 'plugin.toolsearch.cards', 'args': {'limit': 2}},
        ]}
        counts = online_policy.counts(state)
        self.assertEqual(counts, {'online_searches': 1, 'online_fetches': 3})
        self.assertEqual(online_policy.cost_upper_bound_cny(state), 0.025)
        # offline config: no paid cards fetch
        state['offline_mode'] = True
        self.assertEqual(online_policy.counts(state, {'offline_mode': True})['online_fetches'], 1)

    def test_prompt_default_blocked_explicit_allowed_offline_wins(self):
        config = {'max_evidence_chars': 1000}
        blocked = online_policy.prompt_for({'allow_online_tools': False}, config)
        self.assertIn('online_not_allowed', blocked)
        allowed = online_policy.prompt_for(
            {'allow_online_tools': True, 'online_max_searches': 1,
             'online_max_fetches': 1, 'online_max_queries': 1}, config)
        self.assertIn('explicitly allowed', allowed)
        self.assertIn('at most 1 online search', allowed)
        offline = online_policy.prompt_for({'allow_online_tools': True, 'offline_mode': True}, config)
        self.assertIn('offline_mode/offline_tools', offline)
        self.assertFalse(online_policy.allow_online({'allow_online_tools': True}, {'offline_tools': True}))

    def _start_explore(self, folder, allow_online=False, config=None):
        binary = Path(folder) / 'synthetic.elf'
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b'\x7fELF-SYNTHETIC-FIXTURE-NOT-EXECUTABLE')
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()

        class FakeIDA:
            plugins = None

            def metadata(self):
                return {'sha256': sha, 'path': str(binary)}

        config = dict(config or {'max_rounds': 2, 'max_tool_calls': 4,
                                 'max_evidence_chars': 4000})
        with patch.object(agent, 'bind_tools', lambda *a, **k: None), \
                patch.object(agent, 'persist', lambda *a, **k: None), \
                patch.object(agent, 'check_identity', lambda *a, **k: None):
            return agent.start_exploration(
                binary, 'general', 'handoff', FakeIDA(), config,
                allow_online=allow_online, allowlist=['decompile'],
                initial_catalog=False, run_root=folder)

    def test_explore_online_defaults_off_and_flag_enables(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as tmp:
            _, state = self._start_explore(tmp)
            self.assertFalse(state['allow_online_tools'])
            self.assertEqual(state['online_max_searches'], 2)
            self.assertIn('online_not_allowed', online_policy.prompt_for(state, {'max_evidence_chars': 1}))
            _, state = self._start_explore(Path(tmp) / 'second', allow_online=True)
            self.assertTrue(state['allow_online_tools'])
            self.assertIn('explicitly allowed', online_policy.prompt_for(state, {'max_evidence_chars': 1}))
            with self.assertRaises(ValueError):
                self._start_explore(Path(tmp) / 'third', allow_online=True,
                                    config={'offline_tools': True, 'max_evidence_chars': 1})

    def test_gate_enforces_online_search_caps(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as tmp:
            config = {'max_rounds': 3, 'max_tool_calls': 8, 'max_evidence_chars': 6000,
                      'online_max_searches': 1, 'online_max_queries': 1,
                      'online_max_fetches': 1, 'online_max_results': 4}
            _, state, runtime = agent.start_tool_discovery(
                'find a tool', config, run_dir=Path(tmp) / 'run', allow_online=True,
                allowlist='plugin.toolsearch.search,plugin.toolsearch.fetch,plugin.toolsearch.cards')
            ok = {'tool': 'plugin.toolsearch.search',
                  'args': {'query': 'firmware analysis', 'online': True,
                           'max_queries': 1, 'limit': 4}}
            self.assertIsNone(gate.check_request(state, ok, runtime, config))
            query_cap = {'tool': 'plugin.toolsearch.search',
                         'args': {'query': 'x', 'online': True, 'max_queries': 2}}
            self.assertEqual(gate.check_request(state, query_cap, runtime, config)['reason'],
                             'online_query_cap')
            result_cap = {'tool': 'plugin.toolsearch.search',
                          'args': {'query': 'x', 'online': True, 'limit': 5}}
            self.assertEqual(gate.check_request(state, result_cap, runtime, config)['reason'],
                             'online_result_cap')
            state['evidence'].append({'tool': 'plugin.toolsearch.search',
                                      'args': ok['args'], 'ok': True})
            again = gate.check_request(state, ok, runtime, config)
            self.assertEqual(again['reason'], 'online_budget_exhausted')

    def test_gate_enforces_fetch_and_cards_caps(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as tmp:
            config = {'max_rounds': 3, 'max_tool_calls': 8, 'max_evidence_chars': 6000,
                      'online_max_searches': 1, 'online_max_fetches': 1,
                      'online_max_results': 4}
            _, state, runtime = agent.start_tool_discovery(
                'find a tool', config, run_dir=Path(tmp) / 'run', allow_online=True,
                allowlist='plugin.toolsearch.search,plugin.toolsearch.fetch,plugin.toolsearch.cards')
            fetch = {'tool': 'plugin.toolsearch.fetch', 'args': {'url': 'https://example.org/x'}}
            self.assertIsNone(gate.check_request(state, fetch, runtime, config))
            cards_two = {'tool': 'plugin.toolsearch.cards',
                         'args': {'candidates': [{'repo': 'https://example.org/x'}], 'limit': 2}}
            self.assertEqual(gate.check_request(state, cards_two, runtime, config)['reason'],
                             'online_budget_exhausted')
            cards_one = {'tool': 'plugin.toolsearch.cards',
                         'args': {'candidates': [{'repo': 'https://example.org/x'}], 'limit': 1}}
            self.assertIsNone(gate.check_request(state, cards_one, runtime, config))
            state['evidence'].append({'tool': 'plugin.toolsearch.fetch',
                                      'args': fetch['args'], 'ok': True})
            self.assertEqual(gate.check_request(state, fetch, runtime, config)['reason'],
                             'online_budget_exhausted')

    def test_gate_offline_blocks_cards_and_offline_still_works(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as tmp:
            config = {'max_rounds': 2, 'max_tool_calls': 4, 'max_evidence_chars': 4000,
                      'offline_mode': True}
            _, state, runtime = agent.start_tool_discovery(
                'find a tool', config, run_dir=Path(tmp) / 'run',
                allowlist='plugin.toolsearch.search,plugin.toolsearch.cards')
            cards = {'tool': 'plugin.toolsearch.cards', 'args': {'candidates': [], 'limit': 1}}
            self.assertEqual(gate.check_request(state, cards, runtime, config)['reason'],
                             'online_not_allowed')
            offline = {'tool': 'plugin.toolsearch.search',
                       'args': {'query': 'firmware', 'online': False}}
            self.assertIsNone(gate.check_request(state, offline, runtime, config))


if __name__ == '__main__':
    unittest.main()

import json
import unittest

from tools import mock_openai_server as mock


def _payload(goal, observations=None):
    packet = {'task': {'goal': goal}, 'observations': observations or [], 'round': 0}
    return {'model': 'mock-model', 'messages': [
        {'role': 'system', 'content': 'system'},
        {'role': 'user', 'content': json.dumps(packet, ensure_ascii=False)},
    ]}


class MockOpenAIDecisionTest(unittest.TestCase):
    def test_seeded_goal_requests_three_evidence_tools_first(self):
        d = mock._decide(_payload('只分析候选函数 formSetCfm 0x448a4，判断风险'))
        self.assertEqual(d['action'], 'tools')
        tools = [r['tool'] for r in d['requests']]
        self.assertEqual(tools, ['extract_chains', 'entry_role', 'classify_source'])
        self.assertEqual(d['requests'][0]['args'], {'address': '0x448a4'})
        self.assertEqual(d['requests'][1]['args'], {'name': 'formSetCfm'})

    def test_after_evidence_returns_insufficient_finish(self):
        obs = [{'tool': 'extract_chains', 'ok': True},
               {'tool': 'entry_role', 'ok': True},
               {'tool': 'classify_source', 'ok': True}]
        d = mock._decide(_payload('只分析候选函数 formSetCfm 0x448a4，判断风险', obs))
        self.assertEqual(d['action'], 'finish')
        self.assertEqual(d['status'], 'insufficient_evidence')
        self.assertEqual(d['findings'], [])

    def test_seed_goal_phrase_requests_tools(self):
        d = mock._decide(_payload('只分析 seed 指定的函数 formSetCfm 0x448a4，判断风险'))
        self.assertEqual(d['action'], 'tools')
        self.assertEqual(d['requests'][1]['args'], {'name': 'formSetCfm'})

    def test_rule_mode_supports_when_chain_and_handler(self):
        obs = [
            {'id': 'E1', 'tool': 'extract_chains', 'ok': True,
             'result': {'chains': [{'source': {'kind': 'external_input_candidate'}}]}},
            {'id': 'E2', 'tool': 'entry_role', 'ok': True,
             'result': {'role': {'role': 'handler'}}},
            {'id': 'E3', 'tool': 'classify_source', 'ok': True, 'result': {}},
        ]
        d = mock._decide(_payload('只分析 seed 指定的函数 formSetCfm 0x448a4，判断风险', obs),
                         mode='rule')
        self.assertEqual(d['action'], 'finish')
        self.assertEqual(d['status'], 'supported')
        self.assertEqual(d['findings'][0]['address'], '0x448a4')

    def test_no_goal_address_returns_finish_only(self):
        d = mock._decide(_payload('只做工具发现，不扫描'))
        self.assertEqual(d['action'], 'finish')
        self.assertEqual(d['status'], 'insufficient_evidence')

    def test_mock_is_deterministic(self):
        a = mock._decide(_payload('只分析候选函数 x 0x10'))
        b = mock._decide(_payload('只分析候选函数 x 0x10'))
        self.assertEqual(a, b)


if __name__ == '__main__':
    unittest.main()

import json
import unittest
from unittest import mock

import agent


GOOD_BRIEF = {
    'candidate': {'name': 'cand', 'address': '0x1234'},
    'entry_role': 'handler', 'chain_count': 2,
    'chains_top': [{'source': 'websGetVar', 'source_kind': 'external_input_candidate',
                    'source_param': 'p', 'sink': 'strcpy',
                    'sink_helper': 'cand', 'via': 'v', 'sink_category': 'bof'}],
}


class CaseBriefModeTest(unittest.TestCase):
    def setUp(self):
        self.config = {
            'case_brief': {'enabled': True, 'accept_statuses': ['supported'],
                           'min_confidence': 'medium'},
            'max_rounds': 4, 'max_tool_calls': 12,
        }
        self.state = {
            'task': {'goal': '只分析候选函数 cand 0x1234'},
            'evidence': [], 'seen': [], 'tool_calls': 0, 'round': 0,
            'status': 'pending_model', 'protocol_feedback': [],
        }

    def test_guard_requires_handler_and_request_chain(self):
        self.assertEqual(agent._case_brief_guard(GOOD_BRIEF), (True, 'ok'))
        bad = dict(GOOD_BRIEF, entry_role='handler_callee')
        self.assertEqual(agent._case_brief_guard(bad), (False, 'entry_role_not_handler'))
        bad2 = dict(GOOD_BRIEF, chains_top=[{'source_kind': 'config', 'sink': 'printf'}])
        self.assertFalse(agent._case_brief_guard(bad2)[0])

    def test_parse_and_accept_verdict(self):
        v = agent._parse_case_brief_verdict(json.dumps(
            {'status': 'supported', 'confidence': 'medium', 'summary': 'ok',
             'missing_evidence': ['x']}))
        self.assertEqual(v['status'], 'supported')
        self.assertEqual(agent._case_brief_accept(v, GOOD_BRIEF, self.config), (True, 'ok'))
        low = dict(v, confidence='low')
        self.assertEqual(agent._case_brief_accept(low, GOOD_BRIEF, self.config)[0], False)
        self.assertTrue(agent._parse_case_brief_verdict('x {"status":"insufficient_evidence"} y')['status'])

    def test_rule_veto_blocks_demoted_brief_but_allows_keep(self):
        cfg = {'case_brief': {'accept_statuses': ['supported'],
                              'min_confidence': 'medium', 'rule_veto': True,
                              'rule_veto_allow': ['keep']},
               'max_rounds': 4, 'max_tool_calls': 12}
        verdict = {'status': 'supported', 'confidence': 'medium'}
        demoted = dict(GOOD_BRIEF, rule_gate={'decision': 'demoted'})
        keep = dict(GOOD_BRIEF, rule_gate={'decision': 'keep'})
        self.assertEqual(agent._case_brief_accept(verdict, demoted, cfg),
                         (False, 'rule_veto:demoted'))
        self.assertEqual(agent._case_brief_accept(verdict, keep, cfg), (True, 'ok'))

    def test_min_chains_blocks_single_chain_brief(self):
        cfg = {'case_brief': {'accept_statuses': ['supported'],
                              'min_confidence': 'medium', 'min_chains': 2},
               'max_rounds': 4, 'max_tool_calls': 12}
        verdict = {'status': 'supported', 'confidence': 'medium'}
        one = dict(GOOD_BRIEF, chain_count=1)
        two = dict(GOOD_BRIEF, chain_count=2)
        self.assertEqual(agent._case_brief_accept(verdict, one, cfg),
                         (False, 'insufficient_chain_breadth:1'))
        self.assertEqual(agent._case_brief_accept(verdict, two, cfg), (True, 'ok'))

    def test_capacity_gate_requires_capacity_or_confirmed(self):
        cfg = {'case_brief': {'accept_statuses': ['supported'],
                              'min_confidence': 'medium', 'capacity_gate': True},
               'max_rounds': 4, 'max_tool_calls': 12}
        verdict = {'status': 'supported', 'confidence': 'medium'}
        no_cap = dict(GOOD_BRIEF, chains_top=[{
            'source_kind': 'external_input_candidate', 'sink': 'strcpy',
            'sink_category': 'bof', 'memory_write': {'capacity_bytes': None}}],
            rule_gate={'decision': 'keep', 'confirmed': False})
        self.assertEqual(agent._case_brief_accept(verdict, no_cap, cfg),
                         (False, 'no_capacity_evidence'))
        with_cap = dict(no_cap, chains_top=[{
            'source_kind': 'external_input_candidate', 'sink': 'strcpy',
            'sink_category': 'bof', 'memory_write': {'capacity_bytes': 64}}])
        self.assertEqual(agent._case_brief_accept(verdict, with_cap, cfg), (True, 'ok'))

    def test_supported_verdict_finishes_with_brief_evidence(self):
        record_result = {'ok': True, 'id': 'E0001', 'tool': 'case_brief',
                         'result': {'tool': 'case_brief', 'brief': GOOD_BRIEF}}
        with mock.patch.object(agent, 'record', return_value=record_result), \
             mock.patch.object(agent, 'model_request', return_value=json.dumps(
                 {'status': 'supported', 'confidence': 'medium',
                  'summary': 'handler request chain', 'missing_evidence': ['runtime length']})), \
             mock.patch.object(agent, 'run_loop') as run_loop:
            agent.run_case_brief_loop(None, self.state, None, self.config)
        run_loop.assert_not_called()
        self.assertTrue(self.state['case_brief']['accepted'])
        self.assertFalse(self.state['case_brief']['fallback'])
        self.assertEqual(self.state['status'], 'completed')
        self.assertEqual(self.state['review']['status'], 'supported')
        self.assertEqual(self.state['review']['findings'][0]['evidence'][0]['id'], 'E0001')

    def test_insufficient_verdict_falls_back_to_full_online_loop(self):
        record_result = {'ok': True, 'id': 'E0001', 'tool': 'case_brief',
                         'result': {'tool': 'case_brief', 'brief': GOOD_BRIEF}}
        calls = []

        def fake_loop(run_dir, state, ida, cfg):
            calls.append((cfg.get('max_rounds'), cfg.get('max_tool_calls')))
            state['status'] = 'completed'
            state['review'] = {'status': 'insufficient_evidence', 'summary': 'fallback'}

        with mock.patch.object(agent, 'record', return_value=record_result), \
             mock.patch.object(agent, 'model_request', return_value=json.dumps(
                 {'status': 'insufficient_evidence', 'confidence': 'medium',
                  'summary': 'need more', 'missing_evidence': []})), \
             mock.patch.object(agent, 'run_loop', side_effect=fake_loop):
            agent.run_case_brief_loop(None, self.state, None, self.config)
        self.assertEqual(calls, [(4, 12)])
        self.assertTrue(self.state['case_brief']['fallback'])
        self.assertEqual(self.state['case_brief']['fallback_reason'],
                         'verifier_status:insufficient_evidence')
        self.assertFalse(self.state['case_brief']['accepted'])

    def test_bad_brief_guard_skips_online_one_shot(self):
        bad = {'candidate': {'name': 'cand', 'address': '0x1234'},
               'entry_role': 'handler_callee', 'chains_top': []}
        record_result = {'ok': True, 'id': 'E0001', 'tool': 'case_brief',
                         'result': {'tool': 'case_brief', 'brief': bad}}
        with mock.patch.object(agent, 'record', return_value=record_result), \
             mock.patch.object(agent, 'model_request') as req, \
             mock.patch.object(agent, 'run_loop') as run_loop:
            agent.run_case_brief_loop(None, self.state, None, self.config)
        req.assert_not_called()
        run_loop.assert_called_once()
        self.assertTrue(self.state['case_brief']['fallback'])
        self.assertTrue(self.state['case_brief']['fallback_reason'].startswith('brief_guard:'))

    def test_short_brief_second_verify_rejects_without_fallback(self):
        record_result = {'ok': True, 'id': 'E0001', 'tool': 'case_brief',
                         'result': {'tool': 'case_brief', 'brief': GOOD_BRIEF}}
        cfg = dict(self.config)
        cfg['case_brief'] = dict(cfg['case_brief'], second_verify={'enabled': True,
                                                                   'max_chains': 2})
        replies = [json.dumps({'status': 'supported', 'confidence': 'medium',
                               'summary': 'first pass', 'missing_evidence': []}),
                   json.dumps({'verified': False, 'confidence': 'high',
                               'reason': 'capacity unclear', 'missing': ['capacity']})]
        with mock.patch.object(agent, 'record', return_value=record_result), \
             mock.patch.object(agent, 'model_request', side_effect=replies), \
             mock.patch.object(agent, 'run_loop') as run_loop:
            agent.run_case_brief_loop(None, self.state, None, cfg)
        run_loop.assert_not_called()
        self.assertTrue(self.state['case_brief']['second_verify_rejected'])
        self.assertFalse(self.state['case_brief']['accepted'])
        self.assertEqual(self.state['status'], 'completed')
        self.assertEqual(self.state['review']['status'], 'insufficient_evidence')


if __name__ == '__main__':
    unittest.main()

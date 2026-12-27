import unittest
from unittest import mock

from agent_layer import analysis_tools
from agent_layer import route


class FakeIDA:
    def execute(self, tool, args):
        if tool == 'decompile':
            return ('int f(void) {\n  hmac = get();\n  n = strlen(a);\n'
                    '  if (strncmp(hmac, a, n)==0) return 1;\n  return 0;\n}\n')
        if tool == 'function_at':
            return {'address': args['address'], 'name': 'f'}
        raise AssertionError(tool)


class StaticMainToolsTest(unittest.TestCase):
    def test_tools_registered_and_routed(self):
        for name in ('static_rules', 'action_param_chains', 'upload_flow', 'auth_logic'):
            self.assertIn(name, analysis_tools.TOOLS)
            self.assertIn(name, route.WORKFLOWS['autonomous_static_analysis']['tool_allowlist'])

    def test_auth_logic_matches_hmac_prefix_pattern(self):
        r = analysis_tools.execute(FakeIDA(), 'auth_logic', {'address': '0x1000'})
        self.assertTrue(r['found'])
        self.assertEqual(r['match']['rule'], 'attacker_controlled_hmac_prefix_compare')

    def test_static_rules_returns_gate_and_compact_chains(self):
        chain = {'source': {'api': 'websGetVar', 'kind': 'external_input_candidate',
                            'source_param': 'x'},
                 'sink': {'api': 'strcpy', 'helper': 'f', 'via': 'v',
                          'sink_category': 'bof', 'arguments': ['dst', 'src']},
                 'chain_engine': 'mango', 'sink_verified': True}
        fake_body = {'address': '0x1000', 'name': 'f', 'code': 'void f(){}'}
        fake_fk = {'decision': 'keep', 'confirmed': True, 'keep_count': 1,
                   'review_count': 0, 'demoted_count': 0, 'filter_reason': ''}
        with mock.patch.object(analysis_tools, '_function_body', return_value=fake_body), \
             mock.patch.object(analysis_tools, '_entry_role',
                               return_value={'role': {'role': 'handler'}}), \
             mock.patch.object(analysis_tools.main_statement_taint, 'analyze',
                               return_value=[chain]), \
             mock.patch.object(analysis_tools.main_function_keep, 'build',
                               return_value=fake_fk):
            r = analysis_tools.execute(FakeIDA(), 'static_rules', {'address': '0x1000'})
        self.assertEqual(r['rule_gate']['decision'], 'keep')
        self.assertEqual(r['chain_count'], 1)
        self.assertEqual(r['chains_top'][0]['sink'], 'strcpy')
        self.assertTrue(r['chains_top'][0]['sink_verified'])

    def test_action_param_and_upload_wrappers(self):
        with mock.patch.object(analysis_tools.main_action_param, 'analyze',
                               return_value=[{'x': 1}]), \
             mock.patch.object(analysis_tools.main_upload_flow, 'analyze',
                               return_value=[]):
            a = analysis_tools.execute(FakeIDA(), 'action_param_chains', {'address': '0x1000'})
            u = analysis_tools.execute(FakeIDA(), 'upload_flow', {'address': '0x1000'})
        self.assertEqual(a['count'], 1)
        self.assertEqual(u['count'], 0)


if __name__ == '__main__':
    unittest.main()

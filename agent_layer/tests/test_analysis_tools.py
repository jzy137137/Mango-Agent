"""Synthetic checks for local analysis tools exposed to the agent loop."""
import unittest
from unittest.mock import patch

import agent
from agent_layer import analysis_tools, gate


class FakeIDA:
    def __init__(self):
        self.config = {'chain_engine': 'statement'}
        self.plugins = None
        self.mango = None
        self.expected_sha256 = None


class TestLocalAnalysisTools(unittest.TestCase):
    def setUp(self):
        self.ida = agent.IDA({
            'ida_url': 'http://127.0.0.1:1/mcp',
            'timeout_seconds': 1,
            'chain_engine': 'statement',
        })

    def test_extract_chains_uses_current_engine(self):
        chains = [{'source': {'api': 'websGetVar'}, 'sink': {'api': 'system'}}]
        with patch.object(self.ida, 'rpc', return_value={'address': '0x1000'}), \
                patch.object(analysis_tools.statement_taint, 'analyze',
                             return_value=chains) as analyze:
            result = self.ida.execute('extract_chains', {'address': '0x1000'})
        analyze.assert_called_once_with(self.ida, '0x1000')
        self.assertEqual(result['engine'], 'statement')
        self.assertEqual(result['count'], 1)
        self.assertEqual(result['chains'], chains)

    def test_extract_chains_resolves_a_call_site_to_function_start(self):
        chains = [{'sink': {'api': 'system'}}]
        with patch.object(self.ida, 'rpc', return_value={'address': '0x2000'}), \
                patch.object(analysis_tools.statement_taint, 'analyze',
                             return_value=chains) as analyze:
            result = self.ida.execute('extract_chains', {'address': '0x2010'})
        analyze.assert_called_once_with(self.ida, '0x2000')
        self.assertEqual(result['requested_address'], '0x2010')
        self.assertEqual(result['address'], '0x2000')

    def test_extract_chains_reports_known_source_classes(self):
        def rpc(method, params=None):
            if method == 'get_function_by_address':
                return {'address': '0x1000'}
            if method == 'decompile_function':
                return {'code': 'GetValue("lan.ip", v2);'}
            return {}

        with patch.object(self.ida, 'rpc', side_effect=rpc), \
                patch.object(analysis_tools.statement_taint, 'analyze',
                             return_value=[]), \
                patch.object(analysis_tools.source_catalog, 'classify',
                             return_value='config_api'):
            result = self.ida.execute('extract_chains', {'address': '0x1000'})
        self.assertEqual(result['source_classes'], {'GetValue': 'config_api'})

    def test_candidate_queue_deduplicates_callers(self):
        def rpc(method, params=None):
            if method == 'get_function_by_name':
                name = params.get('name')
                return {'address': '0x2000' if name == 'synthetic_caller' else '0x1000',
                        'name': name}
            if method == 'get_xrefs_to':
                return [{'function': {'address': '0x2000', 'name': 'synthetic_caller'}},
                        {'function': {'address': '0x2000', 'name': 'synthetic_caller'}}]
            return {}

        with patch.object(self.ida, 'rpc', side_effect=rpc):
            result = self.ida.execute(
                'candidate_queue', {'focus': 'cmdi', 'offset': 0, 'count': 10})
        self.assertEqual(result['count'], 1)
        self.assertEqual(result['returned'], 1)
        self.assertIsNone(result['next_offset'])
        self.assertEqual(result['candidates'][0]['address'], '0x2000')
        self.assertIn('system', result['candidates'][0]['sinks'])

    def test_candidate_queue_falls_back_to_task_focus(self):
        self.ida.task_focus = 'cmdi'

        def rpc(method, params=None):
            if method == 'get_function_by_name':
                name = params.get('name')
                return {'address': '0x2000' if name == 'synthetic_caller' else '0x1000',
                        'name': name}
            if method == 'get_xrefs_to':
                return [{'function': {'address': '0x2000', 'name': 'synthetic_caller'}}]
            return {}

        with patch.object(self.ida, 'rpc', side_effect=rpc):
            result = self.ida.execute('candidate_queue', {'offset': 0, 'count': 10})
        self.assertEqual(result['focus'], 'cmdi')
        self.assertEqual(result['count'], 1)

    def test_candidate_queue_rejects_unknown_focus(self):
        with self.assertRaises(ValueError):
            self.ida.execute('candidate_queue',
                             {'focus': 'unknown', 'offset': 0, 'count': 10})

    def test_endpoint_auth_flow_and_backward_adapters(self):
        code = ('void synthetic() {\n'
                'websFormDefine("/goform/x", handler);\n'
                'websSecurityHandler(a1);\n'
                'strcpy(dest, src);\n'
                '}')

        def rpc(method, params=None):
            if method == 'decompile_function':
                return code
            if method == 'get_function_by_address':
                return {'address': '0x1000', 'name': 'synthetic'}
            if method == 'get_function_by_name':
                return {'address': '0x2000', 'name': params.get('name')}
            return {}

        class FakeExtractor:
            def __init__(self, *args, **kwargs):
                pass

            def analyze(self, function):
                self.function = function

            def result(self):
                return {'chains': [{'sink': {'api': 'system'}}], 'breakpoints': [],
                        'limitations': ['synthetic']}

        with patch.object(self.ida, 'rpc', side_effect=rpc):
            endpoints = self.ida.execute('map_endpoints', {'address': '0x1000'})
            auth = self.ida.execute('auth_profile', {'address': '0x1000'})
            with patch.object(analysis_tools.backward_slice, 'slice_function',
                              return_value=[{'sink': {'api': 'strcpy'}}]):
                backward = self.ida.execute('backward_slices', {'address': '0x1000'})
            with patch.object(analysis_tools.flow_analysis, 'Extractor', FakeExtractor):
                flow = self.ida.execute('flow_chains', {'address': '0x1000'})
        self.assertEqual(endpoints['count'], 1)
        self.assertEqual(endpoints['endpoints'][0]['handler'], 'handler')
        self.assertIsNotNone(auth['auth'])
        self.assertEqual(backward['slices'][0]['sink']['api'], 'strcpy')
        self.assertEqual(flow['count'], 1)

    def test_candidate_queue_paginates(self):
        def rpc(method, params=None):
            if method == 'get_function_by_name':
                name = params.get('name')
                if name == 'system':
                    return {'address': '0x1000', 'name': name}
                if name == 'caller_a':
                    return {'address': '0x2000', 'name': name}
                if name == 'caller_b':
                    return {'address': '0x4000', 'name': name}
                return {'address': '0x3000', 'name': name}
            if method == 'get_xrefs_to':
                if params.get('address') == '0x1000':
                    return [{'function': {'address': '0x2000', 'name': 'caller_a'}}]
                return [{'function': {'address': '0x4000', 'name': 'caller_b'}}]
            return {}

        with patch.object(self.ida, 'rpc', side_effect=rpc):
            result = self.ida.execute(
                'candidate_queue', {'focus': 'cmdi', 'offset': 0, 'count': 1})
        self.assertEqual(result['returned'], 1)
        self.assertIsNotNone(result['next_offset'])

    def test_classify_source_and_entry_role(self):
        with patch.object(analysis_tools.source_catalog, 'classify',
                          return_value='request_api') as classify:
            result = self.ida.execute('classify_source', {'name': 'websGetVar'})
        self.assertEqual(result['classification'], 'request_api')
        classify.assert_called_once_with(self.ida, 'websGetVar')

        with patch.object(analysis_tools.entry_chain, 'role',
                          return_value={'role': 'handler', 'via': 'formSet'}) as role:
            result = self.ida.execute('entry_role', {'name': 'formSet'})
        self.assertEqual(result['role']['role'], 'handler')
        role.assert_called_once_with(self.ida, 'formSet', depth=1)

    def test_invalid_arguments_are_rejected(self):
        with self.assertRaises(ValueError):
            self.ida.execute('extract_chains', {'address': '0x1000', 'extra': 1})
        with self.assertRaises(ValueError):
            self.ida.execute('extract_chains', {'address': '-0x1'})
        with self.assertRaises(ValueError):
            self.ida.execute('classify_source', {'name': ''})
        with self.assertRaises(ValueError):
            self.ida.execute('entry_role', {'name': 123})

    def test_gate_recognizes_local_tools(self):
        state = {
            'tool_calls': 0, 'seen': [],
            'evidence': [{'id': 'E0001', 'ok': True, 'tool': 'decompile',
                          'args': {'address': '0x1000'},
                          'result': {'address': '0x1000', 'code': 'x'}}],
        }
        ida = FakeIDA()
        config = {'max_tool_calls': 5, 'agent_gate': True}
        self.assertIsNone(gate.check_request(
            state, {'tool': 'extract_chains', 'args': {'address': '0x1000'}},
            ida, config))
        rejection = gate.check_request(
            state, {'tool': 'extract_chains', 'args': {'address': '0xdead'}},
            ida, config)
        self.assertEqual(rejection['reason'], 'address_not_observed')

    def test_prompt_mentions_analysis_tools(self):
        state = {'evidence': [], 'round': 0, 'tool_calls': 0,
                 'binary_sha256': 'synthetic', 'status': 'pending_model',
                 'analysis_kind': 'autonomous'}
        config = {'max_evidence_chars': 1000, 'max_rounds': 3,
                  'max_tool_calls': 5, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        for name in ('extract_chains', 'classify_source', 'entry_role',
                     'candidate_queue', 'map_endpoints', 'auth_profile',
                     'flow_chains', 'backward_slices'):
            self.assertIn(name, packet['instructions'])
        self.assertIn('take a function NAME', packet['instructions'])
        self.assertIn('request-derived value reaching an unsafe', packet['instructions'])

    def test_autonomous_packet_nudges_unused_local_tools(self):
        state = {'evidence': [], 'round': 2, 'tool_calls': 3,
                 'binary_sha256': 'synthetic', 'status': 'pending_model',
                 'analysis_kind': 'autonomous'}
        config = {'max_evidence_chars': 1000, 'max_rounds': 6,
                  'max_tool_calls': 16, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('not used the local analysis tools', packet['instructions'])


if __name__ == '__main__':
    unittest.main()

"""Protocol and safety regression checks. ALL code/model observations here are synthetic."""
import hashlib
import json
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import agent
import external_tool

class TestAgent(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.sha = 'abc'
        self.model_prompts = []
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if self.path == '/v1/chat/completions':
                    owner.model_prompts.append(data['messages'])
                    packet = None if data['messages'][0]['content'].startswith('Return strictly valid JSON') else json.loads(data['messages'][1]['content'])
                    if packet is None:
                        decision = {'status': 'ok'}
                    elif packet.get('analysis_kind') == 'autonomous':
                        steps = [('function_by_name', {'name': 'system'}),
                                 ('xrefs', {'address': '0x1000'}),
                                 ('decompile', {'address': '0x2000'})]
                        if packet['round'] < len(steps):
                            tool, args = steps[packet['round']]
                            decision = {'action': 'tools', 'requests': [{'tool': tool, 'args': args,
                                        'reason': 'SYNTHETIC discovery, no Mango alert'}]}
                        else:
                            decision = {'action': 'finish', 'status': 'supported',
                                'summary': 'SYNTHETIC ONLY: static candidate for manual review',
                                'evidence': [{'id': 'E0005', 'claim': 'synthetic source-to-sink code'}],
                                'missing_evidence': ['real reachability'], 'next_steps': ['manual review'],
                                'findings': [{'title': 'SYNTHETIC ONLY command injection candidate',
                                    'address': '0x2000', 'status': 'supported',
                                    'evidence': [{'id': 'E0005', 'claim': 'synthetic code'}],
                                    'missing_evidence': ['real input validation']} ]}
                    elif packet['round'] == 0:
                        decision = {'action':'tools','requests':[{'tool':'callers',
                            'args':{'address':'0x1000'},'reason':'synthetic: inspect caller'}]}
                    else:
                        decision = {'action':'finish','status':'insufficient_evidence',
                            'summary':'SYNTHETIC TEST ONLY: no dynamic evidence',
                            'evidence':[{'id':'E0002','claim':'synthetic caller inspected'}],
                            'missing_evidence':['external reachability'], 'next_steps':['manual review']}
                    result = {'choices':[{'message':{'content':json.dumps(decision)}}]}
                else:
                    owner.calls.append(data['method'])
                    values = {'get_metadata':{'sha256':owner.sha},
                              'decompile_function':'SYNTHETIC_CODE_ONLY',
                              'get_callers':[{'address':'0x2000','name':'synthetic_caller'}],
                              'list_functions': {'data': [{'address': '0x2000', 'name': 'synthetic_handler'}], 'next_offset': None},
                              'list_strings': {'data': [{'address': '0x3000', 'string': 'SYNTHETIC'}], 'next_offset': None},
                              'list_strings_filter': {'data': [{'address': '0x3000', 'string': 'SYNTHETIC'}], 'next_offset': None},
                              'get_function_by_name': {'address': '0x1000', 'name': 'system'},
                              'get_xrefs_to': [{'address': '0x2010', 'function': {'address': '0x2000'}}]}
                    result = {'jsonrpc':'2.0','id':1,'result':values.get(data['method'])}
                body = json.dumps(result).encode()
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(('127.0.0.1',0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        base = f'http://127.0.0.1:{self.server.server_port}'
        self.config = {'ida_url':base+'/mcp','llm_base_url':base+'/v1','llm_model':'synthetic',
                       'api_key_env':'SYNTHETIC_TEST_KEY','timeout_seconds':3,'max_rounds':3,
                       'max_tool_calls':5,'max_evidence_chars':10000}
        self.state = {'mode':'api-SYNTHETIC','status':'pending_model','candidate':
                      {'sink':{'function':'synthetic_sink','ins_addr':'0x1000'},'rank':0.7},
                      'binary_sha256':'abc','round':0,'seen':[],'tool_calls':0,'evidence':[]}
        self.ida = agent.IDA(self.config)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_http_agent_requests_more_evidence_and_writes_report(self):
        agent.check_identity({'sha256':'abc'},self.ida.metadata())
        agent.record(self.state,'decompile',{'address':'0x1000'},'seed',self.ida,self.config)
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, patch.dict('os.environ',{'SYNTHETIC_TEST_KEY':'synthetic-not-a-secret'}):
            agent.run_loop(Path(folder),self.state,self.ida,self.config)
            self.assertEqual(self.state['status'],'completed')
            self.assertIn('get_callers',self.calls)
            report = agent.read_json(Path(folder)/'report.json')
            self.assertEqual(report['dynamic_validation'],'not_performed')
            self.assertEqual(report['review']['status'],'insufficient_evidence')
            self.assertNotIn('synthetic-not-a-secret',
                             (Path(folder)/'state.json').read_text(encoding='utf-8'))

    def test_wrong_binary_rejected(self):
        with self.assertRaises(ValueError):
            agent.check_identity({'sha256':'wrong'},self.ida.metadata())

    def test_unobserved_citation_rejected(self):
        with self.assertRaises(ValueError):
            agent.validate_finish({'status':'supported','summary':'x','evidence':[{'id':'FAKE','claim':'x'}],
                                   'missing_evidence':[],'next_steps':[]},self.state)

    def test_supported_requires_non_hint_evidence_citation(self):
        state = {'evidence': [
            {'id': 'E0001', 'ok': True, 'tool': 'plugin.fwmap.m2',
             'result': {'ok': True, 'hint_only': True}},
            {'id': 'E0002', 'ok': True, 'tool': 'extract_chains',
             'result': {'chains': []}},
        ]}
        with self.assertRaises(ValueError):
            agent.validate_finish({'status': 'supported', 'summary': 'x',
                                   'evidence': [{'id': 'E0001', 'claim': 'from plugin'}],
                                   'missing_evidence': [], 'next_steps': []}, state)
        agent.validate_finish({'status': 'supported', 'summary': 'x',
                               'evidence': [{'id': 'E0002', 'claim': 'local evidence'}],
                               'missing_evidence': [], 'next_steps': []}, state)

    def test_finish_allows_omitted_next_steps(self):
        decision = {'status': 'insufficient_evidence', 'summary': 'x',
                    'evidence': [], 'missing_evidence': []}
        agent.validate_finish(decision, self.state)
        self.assertEqual(decision['next_steps'], [])

    def test_mutation_tool_rejected(self):
        with self.assertRaises(ValueError):
            self.ida.execute('rename_function',{'address':'0x1000'})

    def test_duplicate_requests_do_not_query_ida_twice(self):
        for _ in range(2):
            agent.record(self.state,'decompile',{'address':'0x1000'},'seed',self.ida,self.config)
        self.assertEqual(self.calls.count('decompile_function'),1)

    def test_exhausted_budget(self):
        self.state['tool_calls'] = 5
        result = agent.record(self.state,'decompile',{'address':'0x1000'},'seed',self.ida,self.config)
        self.assertEqual(result['error'],'tool_budget_exhausted')

    def test_context_truncation_preserves_original_evidence(self):
        original = 'X' * 12000
        self.state['evidence'] = [{'id':'E0001','ok':True,'result':original}]
        packet = agent.request_packet(self.state,self.config)
        self.assertTrue(packet['observations'][0]['truncated'])
        self.assertEqual(self.state['evidence'][0]['result'],original)

    def test_connection_probe_sends_no_firmware(self):
        with patch.dict('os.environ',{'SYNTHETIC_TEST_KEY':'synthetic-not-a-secret'}):
            result = agent.test_model(self.config)
        self.assertFalse(result['firmware_sent'])
        self.assertEqual(len(self.model_prompts[0]), 2)
        self.assertNotIn('candidate', json.dumps(self.model_prompts[0]))

    def test_saved_key_is_encrypted_and_retrievable(self):
        import credentials
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            path = Path(folder) / 'api-key.dpapi'
            with patch.object(credentials, 'KEY_FILE', path):
                credentials.save_key('dummy-key-for-test-only')
                self.assertNotIn(b'dummy-key-for-test-only', path.read_bytes())
                self.assertEqual(credentials.load_key('NONEXISTENT_MANGO_TEST_KEY'), 'dummy-key-for-test-only')

    def start_synthetic_exploration(self, folder, mode='api', seeds=None):
        import hashlib
        binary = Path(folder) / 'synthetic.elf'
        binary.write_bytes(b'\x7fELF-SYNTHETIC-FIXTURE-NOT-EXECUTABLE')
        self.sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        self.config.update(max_rounds=5, max_tool_calls=8, results='DOES-NOT-EXIST.json')
        return agent.start_exploration(binary, 'cmdi', mode, self.ida, self.config,
                                       run_root=folder, seeds=seeds)

    def test_exploration_seed_is_recorded(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            run_dir, state = self.start_synthetic_exploration(folder, seeds=['0x2000'])
            self.assertIn('重点函数：0x2000', state['task']['goal'])
            self.assertTrue(any(
                e['tool'] == 'decompile' and e['args'] == {'address': '0x2000'}
                for e in state['evidence']))

    def test_objective_profiles_bound_the_loop(self):
        config = {}
        agent.apply_objective(config, 'fast')
        self.assertEqual(config, {'max_rounds': 4, 'max_tool_calls': 12})
        agent.apply_objective(config, 'accurate')
        self.assertEqual(config, {'max_rounds': 8, 'max_tool_calls': 24})
        agent.apply_objective(config, 'maximum')
        self.assertEqual(config, {'max_rounds': 10, 'max_tool_calls': 32})
        with self.assertRaises(ValueError):
            agent.apply_objective(config, 'unknown')

    def test_objective_is_added_to_the_packet(self):
        state = {'evidence': [], 'round': 0, 'tool_calls': 0,
                 'binary_sha256': 'synthetic', 'status': 'pending_model',
                 'analysis_kind': 'autonomous', 'objective': 'fast'}
        config = {'max_evidence_chars': 1000, 'max_rounds': 4,
                  'max_tool_calls': 12, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('Objective fast', packet['instructions'])

    def test_path_plan_is_added_to_the_packet(self):
        state = {'evidence': [], 'round': 0, 'tool_calls': 0,
                 'binary_sha256': 'synthetic', 'status': 'pending_model',
                 'analysis_kind': 'autonomous',
                 'path_plan': {'actions': ['candidate_queue', 'extract_chains']}}
        config = {'max_evidence_chars': 1000, 'max_rounds': 4,
                  'max_tool_calls': 12, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('Bounded plan suggestion', packet['instructions'])

    def test_unresolved_chain_wrapper_is_flagged(self):
        state = {'evidence': [{'id': 'E0001', 'ok': True, 'tool': 'extract_chains',
                               'args': {'address': '0x1000'},
                               'result': {'chains': [{'sink': {'api': 'doSystemCmd',
                                                               'wrapper': 'sub_B00FC'}}]}}],
                 'round': 1, 'tool_calls': 1, 'binary_sha256': 'synthetic',
                 'status': 'pending_model', 'analysis_kind': 'autonomous'}
        config = {'max_evidence_chars': 1000, 'max_rounds': 6,
                  'max_tool_calls': 16, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('Unresolved chain wrapper', packet['instructions'])
        self.assertIn('sub_B00FC', packet['instructions'])

    def test_unresolved_chain_helper_is_flagged_and_format_checks_clarified(self):
        state = {'evidence': [{'id': 'E0001', 'ok': True, 'tool': 'extract_chains',
                               'args': {'address': '0x1000'},
                               'result': {'chains': [{'sink': {'api': 'printf',
                                                               'helper': 'sub_C6D58'}}]}}],
                 'round': 1, 'tool_calls': 1, 'binary_sha256': 'synthetic',
                 'status': 'pending_model', 'analysis_kind': 'autonomous'}
        config = {'max_evidence_chars': 1000, 'max_rounds': 6,
                  'max_tool_calls': 16, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('Unresolved chain wrapper/helper', packet['instructions'])
        self.assertIn('sub_C6D58', packet['instructions'])
        self.assertIn('sscanf/strncmp MAC validation do not bound input length',
                      packet['instructions'])
        self.assertIn('Format validation alone is not a', packet['instructions'])

    def test_discovery_mode_tells_model_to_use_candidate_queue(self):
        state = {'evidence': [], 'round': 0, 'tool_calls': 0,
                 'binary_sha256': 'synthetic', 'status': 'pending_model',
                 'analysis_kind': 'autonomous', 'discovery_mode': True}
        config = {'max_evidence_chars': 1000, 'max_rounds': 6,
                  'max_tool_calls': 16, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('No seed function was supplied', packet['instructions'])
        self.assertIn('candidate_queue', packet['instructions'])

    def test_registered_plugin_tools_are_offered_as_firmware_hints(self):
        state = {'evidence': [], 'round': 0, 'tool_calls': 0,
                 'binary_sha256': 'synthetic', 'status': 'pending_model',
                 'analysis_kind': 'autonomous', 'discovery_mode': True,
                 'plugin_descriptions': [{'name': 'fwmap', 'tools': ['plugin.fwmap.routes']}]}
        config = {'max_evidence_chars': 1000, 'max_rounds': 6,
                  'max_tool_calls': 16, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('Additional registered plugins', packet['instructions'])
        self.assertIn('hints, not evidence', packet['instructions'])
        self.assertIn('firmware-level route/endpoint/source discovery', packet['instructions'])
        self.assertIn('recommendation-only', packet['instructions'])

    def test_seeded_run_does_not_push_plugin_discovery(self):
        state = {'evidence': [], 'round': 0, 'tool_calls': 0,
                 'binary_sha256': 'synthetic', 'status': 'pending_model',
                 'analysis_kind': 'autonomous', 'discovery_mode': False,
                 'plugin_descriptions': [{'name': 'fwmap', 'tools': ['plugin.fwmap.routes']}]}
        config = {'max_evidence_chars': 1000, 'max_rounds': 6,
                  'max_tool_calls': 16, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertNotIn('Additional registered plugins', packet['instructions'])
        self.assertNotIn('firmware-level route/endpoint/source discovery',
                         packet['instructions'])

    def test_triage_requires_observed_candidate_queue_entry(self):
        state = {
            'analysis_kind': 'triage', 'max_select': 10,
            'evidence': [{'id': 'E0001', 'tool': 'candidate_queue', 'ok': True,
                          'args': {'focus': 'cmdi', 'offset': 0, 'count': 20},
                          'result': {'candidates': [{'name': 'f', 'address': '0x1000'}]}}],
        }
        decision = {
            'action': 'finish', 'status': 'insufficient_evidence', 'summary': 'synthetic',
            'evidence': [], 'selected_candidates': [{'name': 'f', 'address': '0x1000'}],
            'missing_evidence': [], 'next_steps': [],
        }
        agent.validate_finish(decision, state)
        self.assertEqual(decision['selected_candidates'][0]['address'], '0x1000')
        bad = dict(decision, selected_candidates=[{'name': 'other', 'address': '0x2000'}])
        with self.assertRaises(ValueError):
            agent.validate_finish(bad, state)

    def test_triage_can_select_a_whole_observed_page(self):
        state = {
            'analysis_kind': 'triage', 'max_select': 10,
            'evidence': [{'id': 'E0001', 'tool': 'candidate_queue', 'ok': True,
                          'args': {'focus': 'overflow', 'offset': 100, 'count': 100},
                          'result': {'candidates': [
                              {'name': 'a', 'address': '0x1'},
                              {'name': 'b', 'address': '0x2'}]}}],
        }
        decision = {
            'action': 'finish', 'status': 'insufficient_evidence', 'summary': 'synthetic',
            'evidence': [], 'selected_pages': [100],
            'missing_evidence': [], 'next_steps': [],
        }
        agent.validate_finish(decision, state)
        self.assertEqual([c['address'] for c in decision['selected_candidates']],
                         ['0x1', '0x2'])
        with self.assertRaises(ValueError):
            agent.validate_finish(dict(decision, selected_pages=[0]), state)

    def test_stability_guard_requires_local_evidence(self):
        state = {
            'analysis_kind': 'autonomous', 'stability_guard': True,
            'evidence': [{'id': 'E0001', 'tool': 'decompile', 'ok': True,
                          'args': {'address': '0x1000'}, 'result': 'void f() {}'}],
        }
        decision = {'action': 'finish', 'status': 'insufficient_evidence',
                    'summary': 'synthetic', 'evidence': [], 'findings': [],
                    'missing_evidence': [], 'next_steps': []}
        with self.assertRaises(ValueError) as raised:
            agent.validate_finish(decision, state)
        self.assertIn('Stability guard', str(raised.exception))

    def _strict_supported_state(self):
        state = {
            'analysis_kind': 'autonomous', 'stability_guard': True,
            'task': {'goal': '只分析 seed 指定的函数 target 0x2000'},
            'evidence': [
                {'id': 'E0001', 'tool': 'entry_role', 'ok': True,
                 'args': {'name': 'target'},
                 'result': {'name': 'target', 'role': {'role': 'handler'}}},
                {'id': 'E0002', 'tool': 'extract_chains', 'ok': True,
                 'args': {'address': '0x2000'},
                 'result': {'count': 1, 'chains': [
                     {'source': {'kind': 'external_input_candidate'},
                      'sink': {'api': 'strcpy'}}]}},
                {'id': 'E0003', 'tool': 'classify_source', 'ok': True,
                 'args': {'name': 'sub_2BA8C'},
                 'result': {'classification': 'request_getter'}},
            ],
        }
        decision = {
            'action': 'finish', 'status': 'supported', 'summary': 'synthetic',
            'evidence': [{'id': 'E0001', 'claim': 'synthetic'}],
            'findings': [{'title': 'synthetic handler risk', 'address': '0x2000',
                          'status': 'supported',
                          'evidence': [{'id': 'E0001', 'claim': 'synthetic'}],
                          'missing_evidence': []}],
            'missing_evidence': [], 'next_steps': [],
        }
        return state, decision

    def test_strict_supported_passes_handler_chain_request(self):
        state, decision = self._strict_supported_state()
        agent.validate_finish(decision, state)

    def test_strict_supported_rejects_handler_callee_helper(self):
        state, decision = self._strict_supported_state()
        state['evidence'][0]['result']['role']['role'] = 'handler_callee'
        with self.assertRaises(ValueError) as raised:
            agent.validate_finish(decision, state)
        self.assertIn('handler_callee', str(raised.exception))

    def test_strict_supported_rejects_missing_chain(self):
        state, decision = self._strict_supported_state()
        state['evidence'][1]['result'] = {'count': 0, 'chains': []}
        with self.assertRaises(ValueError) as raised:
            agent.validate_finish(decision, state)
        self.assertIn('extract_chains', str(raised.exception))

    def test_strict_supported_rejects_unreachable_handler(self):
        state, decision = self._strict_supported_state()
        state['evidence'][0]['result']['role']['role'] = 'unreachable'
        with self.assertRaises(ValueError) as raised:
            agent.validate_finish(decision, state)
        self.assertIn('unreachable', str(raised.exception))

    def test_strict_supported_rejects_config_only_source(self):
        state, decision = self._strict_supported_state()
        state['evidence'][2]['result']['classification'] = 'config_api'
        state['evidence'][1]['result']['chains'][0]['source']['kind'] = 'config'
        with self.assertRaises(ValueError) as raised:
            agent.validate_finish(decision, state)
        self.assertIn('request-derived source', str(raised.exception))

    def test_strict_supported_rejects_self_contradicting_summary(self):
        state, decision = self._strict_supported_state()
        decision['findings'][0]['title'] = '未证实路径的溢出风险'
        with self.assertRaises(ValueError) as raised:
            agent.validate_finish(decision, state)
        self.assertIn('unverified', str(raised.exception).lower())

    def test_strict_supported_annotates_callsite_with_canonical_function(self):
        state, decision = self._strict_supported_state()
        state['evidence'].append({
            'id': 'E0004', 'tool': 'decompile', 'ok': True,
            'args': {'address': '0x2004'},
            'result': '/* line: 0, address: 0x2000 */ int __fastcall target(void) {}',
        })
        state['evidence'].append({
            'id': 'E0005', 'tool': 'xrefs', 'ok': True,
            'args': {'address': '0x2004'},
            'result': [{'address': '0x2004', 'type': 'code',
                        'function': {'address': '0x2004', 'name': 'target'}}],
        })
        state['evidence'][1]['args'] = {'address': '0x2004'}
        decision['findings'][0]['address'] = '0x2004'
        agent.validate_finish(decision, state)
        finding = decision['findings'][0]
        self.assertEqual(finding['resolved_function'], 'target')
        self.assertEqual(finding['canonical_address'], '0x2000')

    def test_bounded_evidence_keeps_both_ends(self):
        text = 'HEAD' + ('x' * 200) + 'TAIL'
        item = agent.bounded({'id': 'E0001', 'result': text}, 80)
        self.assertTrue(item['truncated'])
        self.assertIn('HEAD', item['result'])
        self.assertIn('TAIL', item['result'])

    def test_bounded_complete_result_is_compacted_for_the_model(self):
        evidence = {'id': 'E0001', 'result': {
            'plugin': 'fwmap', 'tool': 'run',
            'result': {'ok': True, 'content_mode': 'complete', 'summary': 'summary text',
                       'counts': {'endpoints': 33}, 'limits': ['limited'],
                       'result': {'raw': 'BIG_RAW_RESULT'}}}}
        item = agent.bounded(evidence, 80)
        result = item['result']
        self.assertEqual(result['summary'], 'summary text')
        self.assertEqual(result['counts'], {'endpoints': 33})
        self.assertIn('note', result)
        self.assertNotIn('BIG_RAW_RESULT', json.dumps(item))
        # the evidence ledger keeps the full payload
        self.assertEqual(evidence['result']['result']['result']['raw'], 'BIG_RAW_RESULT')

    def test_autonomous_http_model_and_ida_without_mango_results(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder, patch.dict('os.environ', {'SYNTHETIC_TEST_KEY': 'synthetic-not-a-secret'}):
            self.ida.mango = object()  # previous run's capability must not leak into default-off exploration
            run_dir, state = self.start_synthetic_exploration(folder)
            agent.run_loop(run_dir, state, self.ida, self.config)
            self.assertEqual(state['status'], 'completed')
            self.assertEqual(state['task']['schema'], 'agent-task/1')
            self.assertEqual(state['task']['workflow'], 'autonomous_static_analysis')
            self.assertEqual(state['limits'], {'max_rounds': 5, 'max_tool_calls': 8})
            self.assertIsNone(state['candidate'])
            self.assertNotIn('mango', [e['tool'] for e in state['evidence']])
            self.assertEqual(state['evidence'][-1]['tool'], 'decompile')
            self.assertEqual(state['review']['findings'][0]['address'], '0x2000')
            packet = agent.request_packet(state, self.config)
            self.assertFalse(packet['mango_enabled'])
            self.assertNotIn('Additional tool: mango(', packet['instructions'])
            with self.assertRaises(ValueError):
                self.ida.execute('mango', {'category': 'cmdi', 'timeout_seconds': 1})
            report = agent.read_json(run_dir / 'report.json')
            self.assertEqual(report['manual_verification'], 'pending')
            self.assertNotIn('Mango 原始排名', (run_dir / 'report.md').read_text(encoding='utf-8'))
            self.assertTrue((run_dir / 'model-request-1.json').is_file())
            self.assertTrue((run_dir / 'model-response-1.json').is_file())

    def test_discovery_pagination_and_address_validation(self):
        for tool, args in [('functions', {'offset': 0, 'count': 0}),
                           ('string_page', {'offset': -1, 'count': 10}),
                           ('functions', {'offset': 0, 'count': True}),
                           ('functions', {'offset': 0, 'count': 101}),
                           ('decompile', {'address': '-0x1'}),
                           ('function_by_name', {'name': ''})]:
            with self.assertRaises(ValueError):
                self.ida.execute(tool, args)
        self.assertEqual(self.calls, [])

    def test_changed_ida_database_blocks_further_queries(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            _, state = self.start_synthetic_exploration(folder, 'handoff')
            self.sha = 'different-database'
            evidence = agent.record(state, 'decompile', {'address': '0x2000'}, 'test identity guard', self.ida, self.config)
            self.assertFalse(evidence['ok'])
            self.assertNotIn('decompile_function', self.calls)

    def test_autonomous_handoff_can_resume_without_mango(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            run_dir, state = self.start_synthetic_exploration(folder, 'handoff')
            cfg = Path(folder) / 'config.json'
            agent.save_json(cfg, self.config)
            response = Path(folder) / 'response.json'
            agent.save_json(response, {'action': 'finish', 'status': 'insufficient_evidence',
                                      'summary': 'SYNTHETIC ONLY bounded analysis', 'evidence': [],
                                      'findings': [], 'missing_evidence': ['code'], 'next_steps': []})
            import sys
            with patch.object(sys, 'argv', ['agent.py', '--config', str(cfg), 'resume', str(run_dir), '--response', str(response)]):
                agent.main()
            self.assertEqual(agent.read_json(run_dir / 'state.json')['status'], 'completed')

    def test_autonomous_finish_rejects_unobserved_finding(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            _, state = self.start_synthetic_exploration(folder)
            finish = {'action': 'finish', 'status': 'supported', 'summary': 'synthetic',
                      'evidence': [{'id': 'E0001', 'claim': 'synthetic'}], 'missing_evidence': [], 'next_steps': [],
                      'findings': [{'title': 'synthetic', 'address': '0x2000', 'status': 'supported',
                                    'evidence': [{'id': 'NONEXISTENT', 'claim': 'fake'}], 'missing_evidence': []}]}
            with self.assertRaises(ValueError):
                agent.validate_finish(finish, state)

    def test_external_report_mode_accepts_complete_conclusion_without_local_tools(self):
        state = {
            'analysis_kind': 'autonomous', 'stability_guard': True,
            'accept_external_report': True, 'tool_calls': 1,
            'evidence': [{
                'id': 'E0001', 'tool': 'plugin.fwmap.triage', 'ok': True,
                'args': {}, 'evidence_class': 'external_report',
                'result': {'ok': True, 'content_mode': 'complete',
                           'evidence_class': 'external_report', 'hint_only': False,
                           'summary': 'fwmap kept 1 chain'},
            }],
        }
        finish = {
            'action': 'finish', 'status': 'supported', 'summary': 'fwmap external conclusion',
            'evidence': [{'id': 'E0001', 'claim': 'complete triage report'}],
            'missing_evidence': [], 'next_steps': [],
            'findings': [{
                'title': 'formA', 'address': '0x1000', 'status': 'supported',
                'evidence': [{'id': 'E0001', 'claim': 'fwmap kept chain'}],
                'missing_evidence': [],
            }],
        }
        agent.validate_finish(finish, state)
        state.pop('accept_external_report')
        with self.assertRaises(ValueError):
            agent.validate_finish(finish, state)

    def test_prelude_request_for_only_passes_declared_plugin_args(self):
        plugins = types.SimpleNamespace(tools={
            'plugin.fwmap.triage': ({}, {'properties': {'rootfs': {'type': 'string'}}}),
            'plugin.fwmap.run': ({}, {'properties': {
                'binary': {'type': 'string'}, 'rootfs': {'type': 'string'}}}),
        })
        ida = types.SimpleNamespace(plugins=plugins)
        triage = agent.prelude_request_for(
            'plugin.fwmap.triage', ida, 'C:/synthetic/httpd', 'C:/synthetic/rootfs')
        self.assertEqual(triage, {'rootfs': 'C:/synthetic/rootfs'})
        run = agent.prelude_request_for(
            'plugin.fwmap.run', ida, 'C:/synthetic/httpd', 'C:/synthetic/rootfs')
        self.assertIn('binary', run)
        self.assertEqual(run['rootfs'], 'C:/synthetic/rootfs')

    def test_complete_tool_allowlist_is_complete_first_and_keeps_local_tools(self):
        tools = agent.complete_tool_allowlist('plugin.fwmap.triage')
        self.assertEqual(tools[0], 'plugin.fwmap.triage')
        self.assertIn('function_by_name', tools)
        self.assertIn('extract_chains', tools)
        subset = agent.complete_tool_allowlist(
            'plugin.fwmap.triage', 'plugin.fwmap.triage,extract_chains,decompile')
        self.assertEqual(subset, ['plugin.fwmap.triage', 'extract_chains', 'decompile'])

    def test_non_json_model_response_is_logged_and_bounded(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            run_dir, state = self.start_synthetic_exploration(folder)
            self.config['max_rounds'] = 2
            with patch.object(agent, 'model_request', return_value='not JSON'):
                agent.run_loop(run_dir, state, self.ida, self.config)
            self.assertEqual(state['status'], 'budget_exhausted')
            self.assertEqual(state['round'], 2)
            self.assertEqual(agent.read_json(run_dir / 'model-response-1.json')['content'], 'not JSON')

    def test_failed_tool_cannot_be_final_evidence_and_rejection_is_saved(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            run_dir, state = self.start_synthetic_exploration(folder)
            state['evidence'].append({'id': 'E0003', 'tool': 'decompile', 'args': {'address': '0x1000'},
                                      'reason': 'synthetic failure', 'ok': False, 'error': 'unavailable'})
            state['tool_calls'] = 3
            self.config['max_rounds'] = 1
            packet = agent.request_packet(state, self.config)
            self.assertEqual(packet['failed_request_ids_do_not_cite'], ['E0003'])
            self.assertNotIn('E0003', packet['successful_evidence_ids'])
            self.assertTrue(packet['finish_required'])
            finish = {'action': 'finish', 'status': 'insufficient_evidence',
                      'summary': 'SYNTHETIC INVALID', 'evidence': [{'id': 'E0003', 'claim': 'invalid'}],
                      'findings': [], 'missing_evidence': [], 'next_steps': []}
            with patch.object(agent, 'model_request', return_value=json.dumps(finish)):
                agent.run_loop(run_dir, state, self.ida, self.config)
            self.assertEqual(state['status'], 'budget_exhausted')
            self.assertEqual(state['rejected_finish']['decision'], finish)
            self.assertIn('Invalid or unobserved', state['rejected_finish']['validation_error'])
            self.assertEqual(agent.read_json(run_dir / 'state.json')['rejected_finish']['decision'], finish)

    def test_connection_retry_is_bounded_and_does_not_repeat_tools(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            run_dir, state = self.start_synthetic_exploration(folder)
            reply = json.dumps({'action': 'finish', 'status': 'insufficient_evidence',
                                'summary': 'synthetic', 'evidence': [], 'findings': [],
                                'missing_evidence': [], 'next_steps': []})
            with patch.object(agent, 'model_request', side_effect=[agent.ConnectionFailure('synthetic'), reply]) as mock, patch.object(agent.time, 'sleep'):
                agent.run_loop(run_dir, state, self.ida, self.config)
            self.assertEqual(state['status'], 'completed')
            self.assertEqual(mock.call_count, 2)
            self.assertEqual(state['round'], 1)
            self.assertEqual(state['tool_calls'], 2)
            self.assertEqual(len(agent.read_json(run_dir / 'network-events.json')), 1)

class TestExternalToolPartial(unittest.TestCase):
    def test_partial_result_requires_matching_sha_and_closures(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as folder:
            binary = Path(folder) / 'synthetic.elf'
            binary.write_bytes(b'\x7fELF-SYNTHETIC')
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            config = {'mango_timeout_seconds': 10, 'mango_max_timeout_seconds': 20,
                      'max_mango_calls': 1, 'mango_python': 'python',
                      'mango_source': 'synthetic-source'}
            tool = external_tool.ExternalTool(config, binary, sha, Path(folder))
            target = Path(folder) / 'mango-partial'
            target.mkdir()
            (target / 'cmdi_results.json').write_text(
                json.dumps({'sha256': sha, 'closures': [{'rank': 1}]}), encoding='utf-8')
            self.assertEqual(tool._partial_result(target, 'cmdi')['closures'],
                             [{'rank': 1}])
            (target / 'cmdi_results.json').write_text(
                json.dumps({'sha256': 'wrong', 'closures': [{'rank': 1}]}),
                encoding='utf-8')
            self.assertIsNone(tool._partial_result(target, 'cmdi'))
            command = tool._command('cmdi', 'doSystemCmd', True, target)
        self.assertIn('--sink', command)
        self.assertIn('doSystemCmd', command)
        self.assertIn('--concise', command)


class TestJsonModeCompatibility(unittest.TestCase):
    def test_json_mode_adds_instruction_without_mutating_caller(self):
        messages = [{'role': 'user', 'content': 'Return facts only.'}]
        config = {'timeout_seconds': 3, 'llm_options': {'response_format': {'type': 'json_object'}}}
        reply = {'choices': [{'message': {'content': '{"facts":{}}'}}]}
        with patch.object(agent, 'model_settings', return_value=('https://example.invalid', 'test', 'secret')), patch.object(agent, 'http_json', return_value=reply) as request:
            agent.model_request(config, messages)
        sent = request.call_args.args[1]['messages']
        self.assertTrue(any('json' in m['content'].lower() for m in sent))
        self.assertEqual(messages, [{'role': 'user', 'content': 'Return facts only.'}])

if __name__ == '__main__':
    unittest.main()

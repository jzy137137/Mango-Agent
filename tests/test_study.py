"""Three-stage tests with synthetic code/model/tool data, never real vulnerabilities."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import agent
from mango.analysis.flow_analysis import Extractor
from mango.analysis import endpoint_analysis
from mango.rules import fact_rules
from mango.core import memory_model
from mango.rules import triage
from mango.tools.study_pipeline import Pipeline


def fn(name, code, address='0x1000', evidence='E0001'):
    return {'name': name, 'code': code, 'address': address, 'evidence_id': evidence}


def unknown_facts():
    return {'facts': {key: {'value': 'unknown', 'citations': []} for key in fact_rules.FIELDS}}


class TestFlow(unittest.TestCase):
    def engine(self, code, helpers=None, depth=2):
        helpers = helpers or {}
        engine = Extractor(lambda name: helpers.get(name), max_depth=depth)
        engine.analyze(fn('handler', code))
        return engine.result()

    def test_pointer_declaration_source_and_string_copy(self):
        result = self.engine('void handler(void *wp){ char buf[80]; char *x = websGetVar(wp,"v",""); strcpy(buf,x); system(buf); }')
        self.assertTrue(any(c['sink']['api'] == 'system' for c in result['chains']))
        self.assertTrue(all(c['status'] == 'candidate_only' for c in result['chains']))

    def test_constants_are_not_sources(self):
        self.assertEqual(self.engine('void handler(){ system("echo fixed"); }')['chains'], [])

    def test_direct_parameter_and_return_propagation(self):
        helper = fn('pass', 'char *pass(char *a1){ return a1; }', '0x2000', 'E0002')
        result = self.engine('void handler(void *wp){ char *x = websGetVar(wp,"v",""); char *y = pass(x); system(y); }', {'pass': helper})
        self.assertTrue(any(c['sink']['api'] == 'system' for c in result['chains']))
        steps = result['chains'][-1]['propagation']
        self.assertTrue(any(s['kind'] == 'parameter_binding' for s in steps))
        self.assertTrue(any(s['kind'] == 'call_return' for s in steps))

    def test_unknown_return_does_not_invent_propagation(self):
        result = self.engine('void handler(void *wp){ char *x = websGetVar(wp,"v",""); char *y = unknown(x); system(y); }')
        self.assertEqual(result['chains'], [])
        self.assertTrue(any(g['reason'] == 'unknown_call_effect' for g in result['breakpoints']))

    def test_depth_and_alias_gaps_are_retained(self):
        result = self.engine('void handler(void *wp){ char *x = websGetVar(wp,"v",""); helper(x); x[1]=0; system(x); }', depth=0)
        reasons = {g['reason'] for g in result['breakpoints']}
        self.assertIn('depth_limit', reasons)
        self.assertIn('alias_or_memory_access_unresolved', reasons)


class TestEndpointsAndRules(unittest.TestCase):
    def test_memory_rules_require_capacity_evidence_not_shell(self):
        chain = {'source': {'kind': 'external_input_candidate'}, 'sink': {'api': 'strcpy'}}
        fields = fact_rules.fields_for(chain)
        self.assertNotIn('shell_execution', fields)
        facts = {key: {'value': 'yes', 'citations': []} for key in fields}
        facts['guard_effective']['value'] = 'no'
        facts['write_exceeds_capacity']['value'] = 'unknown'
        self.assertEqual(fact_rules.grade(chain, facts, [])['status'], 'insufficient_evidence')
        facts['write_exceeds_capacity']['value'] = 'yes'
        self.assertEqual(fact_rules.grade(chain, facts, [])['status'], 'supported')

    def test_unrelated_function_gap_does_not_block_chain(self):
        chain = {'source': {'kind': 'external_input_candidate', 'location': {'function_address': '0x1000'}},
                 'sink': {'api': 'system', 'function_address': '0x1000'}}
        facts = {key: {'value': 'yes', 'citations': []} for key in fact_rules.FIELDS}
        facts['guard_effective']['value'] = 'no'
        gap = {'id': 'G1', 'reason': 'indirect_call', 'location': {'function_address': '0x2000'}}
        self.assertEqual(fact_rules.grade(chain, facts, [gap])['status'], 'supported')
        gap['location']['function_address'] = '0x1000'
        self.assertEqual(fact_rules.grade(chain, facts, [gap])['status'], 'insufficient_evidence')
        gap['location'] = {}
        self.assertEqual(fact_rules.grade(chain, facts, [gap])['status'], 'insufficient_evidence')

    def test_registration_is_not_verified_access(self):
        function = fn('register', 'void register(){ websFormDefine("submit", handler); }')
        rows = endpoint_analysis.extract(function, lambda name: {'address': '0x2000'})
        self.assertEqual(rows[0]['mapping_status'], 'found')
        self.assertEqual(rows[0]['access_conditions_status'], 'unverified')

    def test_xrefs_are_only_mapping_candidates(self):
        result = endpoint_analysis.xref_hints('/test', {'id': 'E0002', 'result': [{'address': '0x3000', 'function': None}]})
        self.assertEqual(result[0]['mapping_status'], 'candidate')

    def test_ordinary_call_argument_pairs_are_not_dispatch_entries(self):
        function = fn('handler', 'void handler(){ GetValue("lan.ip", value); printf("text", arg); }')
        self.assertEqual(endpoint_analysis.extract(function, lambda name: {'address': '0x2000'}), [])

    def test_facts_reject_invented_statement_and_model_verdict(self):
        function = fn('handler', 'void handler(){ system("fixed"); }')
        response = unknown_facts()
        response['facts']['reachable'] = {'value': 'yes', 'citations': [{'evidence_id': 'E0001', 'statement': 99}]}
        with self.assertRaises(ValueError):
            fact_rules.validate(response, [function])
        with self.assertRaises(ValueError):
            fact_rules.validate({'verdict': 'supported', **unknown_facts()}, [function])

    def test_rules_require_complete_evidence_and_keep_unknowns(self):
        chain = {'source': {'kind': 'external_input_candidate'}, 'sink': {'api': 'system'}}
        facts = {key: {'value': 'yes', 'citations': []} for key in fact_rules.FIELDS}
        facts['guard_effective']['value'] = 'no'
        self.assertEqual(fact_rules.grade(chain, facts, [])['status'], 'supported')
        self.assertEqual(fact_rules.grade(chain, facts, [{'id': 'G1', 'reason': 'indirect_call'}])['status'], 'insufficient_evidence')
        facts['shell_execution']['value'] = 'unknown'
        self.assertEqual(fact_rules.grade(chain, facts, [])['status'], 'insufficient_evidence')


class TestPipeline(unittest.TestCase):
    def test_three_stages_and_supplementary_queries_share_budget(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            binary = root / 'fixture'
            binary.write_bytes(b'\x7fELFSYNTHETIC')
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            class FakeIDA:
                def metadata(self):
                    return {'sha256': sha}
                def execute(self, tool, args):
                    if tool == 'decompile':
                        return 'void handler(void *wp){ char *x = websGetVar(wp,"v",""); system(x); }'
                    if tool in {'xrefs', 'callers'}:
                        return []
                    raise ValueError('No function')
            invalid = unknown_facts()
            invalid['facts']['reachable'] = {'value': 'yes', 'citations': [{'evidence_id': 'E0001', 'statement': 999}]}
            replies = [agent.ConnectionFailure('synthetic transient failure'), json.dumps({'action': 'tools', 'requests': [{'tool': 'callers', 'args': {'address': '0x1000'}}]}), json.dumps(invalid), json.dumps(unknown_facts())]
            with patch.object(agent, 'model_request', side_effect=replies):
                pipeline = Pipeline(binary, '0x1000', {'max_evidence_chars': 12000}, FakeIDA(), root / 'out', 8, 1, 4)
                report = pipeline.run(use_model=True)
            self.assertEqual(pipeline.state['status'], 'completed')
            self.assertEqual(pipeline.state['tool_calls'], 3)
            self.assertEqual(report['reviews'][0]['review']['status'], 'insufficient_evidence')
            self.assertEqual(pipeline.state['model_requests'], 4)
            self.assertTrue((root / 'out' / 'fact-network-1.json').is_file())
            self.assertTrue((root / 'out' / 'fact-validation-3.json').is_file())
            corrected = agent.read_json(root / 'out' / 'fact-request-4.json')
            self.assertTrue(json.loads(corrected[1]['content'])['validation_feedback'])
            self.assertTrue((root / 'out' / 'report.json').is_file())
            second = agent.read_json(root / 'out' / 'fact-request-3.json')
            self.assertTrue(any(e['tool'] == 'callers' for e in json.loads(second[1]['content'])['observations']))


class TestGapSeverity(unittest.TestCase):
    def test_gap_severity_is_recorded(self):
        engine = Extractor(lambda name: None, max_depth=2)
        engine.gap('caller_context_limit', {})
        engine.gap('unknown_call_effect', {})
        engine.gap('alias_or_memory_access_unresolved', {})
        by_reason = {g['reason']: g['severity'] for g in engine.result()['breakpoints']}
        self.assertEqual(by_reason['caller_context_limit'], 'background')
        self.assertEqual(by_reason['unknown_call_effect'], 'fatal')
        self.assertEqual(by_reason['alias_or_memory_access_unresolved'], 'blocking')

    def test_background_gap_does_not_block_supported(self):
        chain = {'source': {'kind': 'external_input_candidate'}, 'sink': {'api': 'system'}}
        facts = {key: {'value': 'yes', 'citations': []} for key in fact_rules.FIELDS}
        facts['guard_effective']['value'] = 'no'
        review = fact_rules.grade(chain, facts, [{'id': 'G1', 'reason': 'caller_context_limit', 'location': {}}])
        self.assertEqual(review['status'], 'supported')
        self.assertIn('caller_context_limit', review['background_gap_reasons'])
        blocked = fact_rules.grade(chain, facts, [{'id': 'G2', 'reason': 'unknown_call_effect', 'location': {}}])
        self.assertEqual(blocked['status'], 'insufficient_evidence')


class TestFieldCapacity(unittest.TestCase):
    def test_field_reference_and_constant_offset(self):
        field = memory_model.field_reference('&p->name[4]')
        self.assertEqual((field['base'], field['field'], field['offset_bytes']), ('p', 'name', 4))
        self.assertEqual(memory_model.field_reference('p.buf')['field'], 'buf')
        self.assertIsNone(memory_model.field_reference('p->buf[i]'))

    def test_field_destination_keeps_capacity_unknown(self):
        dest = memory_model.destination('p->buf', {})
        self.assertEqual((dest['base'], dest['field']), ('p', 'buf'))
        self.assertEqual(dest['capacity_status'], 'unknown')
        self.assertEqual(dest['field_capacity_status'], 'unverified')
        self.assertEqual(memory_model.destination('&p->buf[8]', {})['offset_bytes'], 8)


class TestFactCoverage(unittest.TestCase):
    def test_cited_facts_cover_extraction_gaps(self):
        chain = {'source': {'kind': 'external_input_candidate'}, 'sink': {'api': 'sscanf'}}
        facts = {key: {'value': 'yes', 'citations': []} for key in fact_rules.fields_for(chain)}
        facts['guard_effective'] = {'value': 'no', 'citations': []}
        gaps = [{'id': 'G1', 'reason': 'control_flow_not_proven', 'location': {}},
                {'id': 'G2', 'reason': 'formatted_output_bounds_unverified', 'location': {}}]
        review = fact_rules.grade(chain, facts, gaps)
        self.assertEqual(review['status'], 'supported')
        self.assertEqual(review['covered_gap_reasons'],
                         ['control_flow_not_proven', 'formatted_output_bounds_unverified'])
        facts['write_exceeds_capacity'] = {'value': 'unknown', 'citations': []}
        self.assertEqual(fact_rules.grade(chain, facts, gaps)['status'], 'insufficient_evidence')


class TestCommandChainGaps(unittest.TestCase):
    def test_command_chain_ignores_format_width_gap(self):
        chain = {'source': {'kind': 'external_input_candidate'}, 'sink': {'api': 'system'}}
        facts = {key: {'value': 'yes', 'citations': []} for key in fact_rules.fields_for(chain)}
        facts['guard_effective'] = {'value': 'no', 'citations': []}
        review = fact_rules.grade(chain, facts, [
            {'id': 'G1', 'reason': 'formatted_output_bounds_unverified', 'location': {}}])
        self.assertEqual(review['status'], 'supported')
        self.assertIn('formatted_output_bounds_unverified', review['background_gap_reasons'])

    def test_indirect_call_severity_depends_on_taint(self):
        engine = Extractor(lambda name: None, max_depth=2)
        engine.gap('indirect_call_untainted', {})
        engine.gap('indirect_call', {})
        by_reason = {g['reason']: g['severity'] for g in engine.result()['breakpoints']}
        self.assertEqual(by_reason['indirect_call_untainted'], 'background')
        self.assertEqual(by_reason['indirect_call'], 'blocking')


    def test_do_system_cmd_is_a_command_sink(self):
        chain = {'source': {'kind': 'external_input_candidate'}, 'sink': {'api': 'doSystemCmd'}}
        facts = {key: {'value': 'yes', 'citations': []} for key in fact_rules.fields_for(chain)}
        facts['guard_effective'] = {'value': 'no', 'citations': []}
        self.assertEqual(fact_rules.grade(chain, facts, [])['status'], 'supported')


class TestConditionalSource(unittest.TestCase):
    def kind(self, code, caller='handler'):
        engine = Extractor(lambda name: None, max_depth=2)
        engine.return_sources.add('vendor_get')
        engine.conditional_sources.add('vendor_get')
        engine.external_fields = frozenset({'sysps'})
        engine.analyze(fn(caller, code))
        return engine.result()['chains'][0]['source']['kind']

    def test_field_literal_controls_source_kind(self):
        self.assertEqual(
            self.kind('void handler(int a1){ char *x=vendor_get(a1,"SYSPS"); system(x); }'),
            'external_input_candidate')
        self.assertEqual(
            self.kind('void handler(int a1){ char *x=vendor_get(a1,"user"); system(x); }'),
            'controllability_unverified')

    def test_handler_caller_promotes_without_page_match(self):
        self.assertEqual(
            self.kind('void form_set(int a1){ char *x=vendor_get(a1,"mac"); system(x); }', caller='form_set'),
            'external_input_candidate')
        self.assertEqual(
            self.kind('void sub_inner(int a1){ char *x=vendor_get(a1,"mac"); system(x); }', caller='sub_inner'),
            'controllability_unverified')

    def test_get_handler_and_config_key_guard(self):
        self.assertEqual(
            self.kind('void get_info(int a1){ char *x=vendor_get(a1,"mac"); system(x); }', caller='get_info'),
            'external_input_candidate')
        self.assertEqual(
            self.kind('void get_info(int a1){ char *x=vendor_get(a1,"password"); system(x); }', caller='get_info'),
            'controllability_unverified')


class TestPipelineSupported(unittest.TestCase):
    def test_end_to_end_supported_with_cited_facts(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            binary = root / 'fixture'
            binary.write_bytes(b'\x7fELFSYNTHETIC')
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()

            class FakeIDA:
                def metadata(self):
                    return {'sha256': sha}

                def execute(self, tool, args):
                    if tool == 'decompile':
                        return ('void handler(void *wp){ char *x = websGetVar(wp,"v","");'
                                ' system(x); }')
                    if tool in {'xrefs', 'callers'}:
                        return []
                    raise ValueError('No function')

            cited = [{'evidence_id': 'E0001', 'statement': 0}]
            facts = {'facts': {key: {'value': 'yes', 'citations': cited}
                               for key in fact_rules.FIELDS}}
            facts['facts']['guard_effective'] = {'value': 'no', 'citations': cited}
            replies = [json.dumps(facts) for _ in range(4)]
            with patch.object(agent, 'model_request', side_effect=replies):
                pipeline = Pipeline(binary, '0x1000',
                                    {'max_evidence_chars': 12000, 'sop_enforce': False},
                                    FakeIDA(), root / 'out', 12, 1, 4)
                report = pipeline.run(use_model=True)
            self.assertEqual(report['reviews'][0]['review']['status'], 'supported')
            self.assertIn('## 人工证据复核', (root / 'out' / 'report.md').read_text(encoding='utf-8'))


class TestTriage(unittest.TestCase):
    def test_sites_merge_by_call_site_and_bucket(self):
        common = {'function': 'handler', 'function_address': '0x1000', 'index': 1,
                  'code': 'strcpy(buf, x)'}
        report = {'function': 'handler', 'address': '0x1000', 'flow': {'breakpoints': [], 'chains': [
            {'source': {'api': 'websGetVar', 'kind': 'external_input_candidate'},
             'sink': dict(common, api='strcpy'),
             'memory_write': {'destination': {'capacity_status': 'unknown'}}},
            {'source': {'api': 'GetValue', 'kind': 'configuration_unverified'},
             'sink': dict(common, api='strcpy'),
             'memory_write': {'destination': {'capacity_status': 'unknown'}}},
            {'source': {'api': 'websGetVar', 'kind': 'external_input_candidate'},
             'sink': {'function': 'handler', 'function_address': '0x1000', 'index': 2,
                      'code': 'strncpy(dst, x, 8)', 'api': 'strncpy'},
             'memory_write': {'destination': {'capacity_bytes': 64, 'capacity_status': 'object_extent_only'},
                              'length_expression': '8'}},
        ]}}
        data = triage.build(report)
        self.assertEqual(data['sites'], 2)
        self.assertEqual(data['compression'], 1.5)
        self.assertEqual(data['bucket_counts']['A'], 1)
        self.assertEqual(data['bucket_counts']['B'], 1)

    def test_no_chain_becomes_d(self):
        data = triage.build({'function': 'h', 'address': '0x1000',
                             'flow': {'chains': [], 'breakpoints': [
                                 {'reason': 'control_flow_not_proven'}]}})
        self.assertEqual(data['bucket_counts']['D'], 1)
        self.assertTrue(data['no_chain'][0]['gap_reasons'])


class TestModelScope(unittest.TestCase):
    def test_triage_a_skips_non_a_chain(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            binary = root / 'fixture'
            binary.write_bytes(b'\x7fELFSYNTHETIC')
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()

            class FakeIDA:
                def metadata(self):
                    return {'sha256': sha}

                def execute(self, tool, args):
                    if tool == 'decompile':
                        return ('void handler(void *wp){ char buf[8];'
                                ' char *x=websGetVar(wp,"v",""); strncpy(buf,x,1); }')
                    if tool in {'xrefs', 'callers'}:
                        return []
                    raise ValueError('No function')

            with patch.object(agent, 'model_request', side_effect=AssertionError('model called')):
                pipeline = Pipeline(binary, '0x1000',
                                    {'max_evidence_chars': 12000, 'model_scope': 'triage_a'},
                                    FakeIDA(), root / 'out', 8, 1, 4)
                pipeline.run(use_model=True)
            self.assertEqual(pipeline.state['model_requests'], 0)
            self.assertEqual(pipeline.reviews[0]['review']['execution_status'], 'not_analyzed')
            self.assertIn('A 桶', pipeline.reviews[0]['review']['reason'])


class TestModelFallback(unittest.TestCase):
    """No-chain candidates get a cited model fallback without changing keep."""

    MODEL_CONFIG = {
        'llm_base_url': 'https://api.example.test',
        'llm_model': 'deepseek-chat',
        'api_key_env': 'MANGO_AGENT_API_KEY',
        'max_evidence_chars': 12000,
    }

    def make_pipeline(self, root, config=None, code=None):
        binary = root / 'fixture'
        binary.write_bytes(b'\x7fELFSYNTHETIC')
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        code = code or 'void handler(int a1){ char *x = unknown_getter(a1); }'

        class FakeIDA:
            def metadata(self):
                return {'sha256': sha}

            def execute(self, tool, args):
                if tool == 'decompile':
                    return code
                if tool in {'xrefs', 'callers'}:
                    return []
                raise ValueError('No function')

        settings = {'max_evidence_chars': 12000}
        settings.update(config or {})
        return Pipeline(binary, '0x1000', settings, FakeIDA(), root / 'out', 8, 1, 4), root / 'out'

    @staticmethod
    def reply(statement=0, confidence='low', evidence=True):
        item = {
            'title': 'Unresolved getter value',
            'source': 'unknown_getter',
            'sink': 'unknown',
            'parameter': 'a1',
            'endpoint': 'unknown',
            'confidence': confidence,
            'next_step': 'manual review and targeted dynamic probe',
        }
        if evidence:
            item['evidence'] = [{'evidence_id': 'E0001', 'statement': statement}]
        else:
            item['evidence'] = []
        return json.dumps({
            'summary': 'Static extraction produced no chain; the getter path still needs review.',
            'function_role': 'helper',
            'candidate_hypotheses': [item],
            'missing_evidence': ['no sink statement visible'],
            'notes': 'hypothesis only, not a confirmed vulnerability',
        })

    def test_no_chain_falls_back_to_model_and_stays_unresolved(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            pipeline, out = self.make_pipeline(root, self.MODEL_CONFIG)
            with patch.object(agent, 'model_settings',
                              return_value=('https://api.example.test', 'deepseek-chat', 'test-key')), \
                    patch.object(agent, 'model_request', return_value=self.reply()) as mocked:
                report = pipeline.run()
            self.assertEqual(mocked.call_count, 1)
            self.assertEqual(pipeline.state['model_requests'], 1)
            self.assertEqual(report['analysis_status'], 'no_chain_extracted')
            self.assertEqual(report['model_fallback']['status'], 'completed')
            self.assertEqual(report['model_fallback']['function_role'], 'helper')
            self.assertEqual(report['model_fallback']['candidate_hypotheses'][0]['title'],
                             'Unresolved getter value')
            self.assertNotIn(report['keep'].get('decision'), {'keep', 'review'})
            self.assertEqual(pipeline.state['model_fallback']['status'], 'completed')
            self.assertIn('模型回退分析', pipeline.state['review']['summary'])
            self.assertTrue((out / 'model-fallback-request-1.json').is_file())
            self.assertTrue((out / 'model-fallback-response-1.json').is_file())
            self.assertTrue((out / 'model-fallback-validated-1.json').is_file())
            markdown = (out / 'report.md').read_text(encoding='utf-8')
            self.assertIn('模型回退分析', markdown)
            self.assertIn('H1. Unresolved getter value', markdown)
            self.assertIn('no sink statement visible', markdown)

    def test_no_chain_fallback_skipped_without_model_config(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            pipeline, out = self.make_pipeline(root)
            with patch.object(agent, 'model_request', side_effect=AssertionError('model called')):
                report = pipeline.run()
            self.assertEqual(pipeline.state['model_requests'], 0)
            self.assertEqual(report['model_fallback']['status'], 'skipped')
            self.assertEqual(report['model_fallback']['reason'], 'model_not_configured')
            self.assertIn('模型回退未完成', (out / 'report.md').read_text(encoding='utf-8'))

    def test_no_chain_fallback_can_be_disabled(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            pipeline, out = self.make_pipeline(root, self.MODEL_CONFIG)
            with patch.object(agent, 'model_request', side_effect=AssertionError('model called')):
                report = pipeline.run(model_fallback=False)
            self.assertEqual(pipeline.state['model_requests'], 0)
            self.assertEqual(report['model_fallback']['status'], 'disabled')
            self.assertIn('模型回退未完成', (out / 'report.md').read_text(encoding='utf-8'))

    def test_fallback_rejects_unobserved_citation_without_crashing(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            pipeline, out = self.make_pipeline(root, self.MODEL_CONFIG)
            with patch.object(agent, 'model_settings',
                              return_value=('https://api.example.test', 'deepseek-chat', 'test-key')), \
                    patch.object(agent, 'model_request',
                                 return_value=self.reply(statement=99, confidence='medium')):
                report = pipeline.run()
            self.assertEqual(pipeline.state['status'], 'completed')
            self.assertEqual(report['model_fallback']['status'], 'failed')
            self.assertIn('unobserved evidence', report['model_fallback']['reason'])
            self.assertTrue((out / 'model-fallback-error-1.json').is_file())
            self.assertIn('模型回退未完成', (out / 'report.md').read_text(encoding='utf-8'))

    def test_fallback_balance_error_sets_model_block(self):
        with tempfile.TemporaryDirectory(dir=agent.ROOT) as temp:
            root = Path(temp)
            pipeline, _ = self.make_pipeline(root, self.MODEL_CONFIG)
            with patch.object(agent, 'model_settings',
                              return_value=('https://api.example.test', 'deepseek-chat', 'test-key')), \
                    patch.object(agent, 'model_request',
                                 side_effect=agent.ModelBalanceError('HTTP 402: synthetic')):
                report = pipeline.run()
            self.assertEqual(pipeline.state['status'], agent.MODEL_BALANCE_BLOCKED)
            self.assertEqual(report['model_fallback']['status'], 'blocked_model_balance')
            self.assertEqual(pipeline.state['model_block']['stage'], 'model_fallback')
            self.assertEqual(report['model_block']['stage'], 'model_fallback')


if __name__ == '__main__':
    unittest.main()

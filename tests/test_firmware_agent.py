"""Unit tests for the API-driven firmware orchestrator (no VM/API access)."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from mango.tools.firmware_agent import (
    FirmwareAgent,
    adapter_host_port,
    allow_host_sources,
    auth_from_adapter,
    batch_requested,
    classify_dynamic,
    detect_web_binary,
    function_lookup_name,
    load_cve_references,
    parse_cve_list,
    validate_cve_mapping,
    validate_probe,
    validate_raw_cve_mapping,
)
from mango.analysis import lua_study
from mango.dynamic.new_firmware_pipeline import _host_source_allowlist


MAPPING = {
    'cve_id': 'CVE-2026-12806',
    'vendor': 'Edimax',
    'product': 'BR-6478AC V2',
    'version': '1.23',
    'function': 'formWlSiteSurvey',
    'endpoint': '/goform/formWlSiteSurvey',
    'parameters': ['selSSID'],
    'vulnerability_type': 'buffer_overflow',
    'authentication': 'unknown',
    'confidence': 'high',
    'evidence': ['Edimax BR-6478AC V2 1.23', 'function formWlSiteSurvey'],
}

PROBE = {
    'method': 'POST',
    'path': '/goform/formWlSiteSurvey',
    'body_template': 'done=1&selChan=1&submit-url=&selSSID={payload}',
    'payload_kind': 'long_a',
    'payload_length': 2048,
    'payload': '',
    'control_body': 'done=1&selChan=1&submit-url=&selSSID=safeSSID',
    'markers': [],
    'expected': 'crash',
    'confidence': 'medium',
    'reason': 'guard field done=1 reaches the vulnerable branch',
}

JNAP_ENDPOINT = 'http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed'
JNAP_MAPPING = {
    'cve_id': 'CVE-2026-155219',
    'vendor': 'Linksys',
    'product': 'MBE7000',
    'version': '1.0.14',
    'function': 'stopBlinkingNodeLed',
    'endpoint': JNAP_ENDPOINT,
    'parameters': ['delayTimer'],
    'vulnerability_type': 'command_injection',
    'authentication': 'required',
    'confidence': 'high',
    'evidence': ['JNAP StopBlinkingNodeLed'],
}

JNAP_PROBE = {
    'mode': 'jnap',
    'method': 'POST',
    'path': '/JNAP/',
    'action': JNAP_ENDPOINT,
    'body_template': '{"delayTimer": {payload_json}}',
    'payload_kind': 'literal',
    'payload': '0; touch /tmp/pilot_jnap_marker;',
    'control_body': '{"delayTimer": 0}',
    'markers': ['/tmp/pilot_jnap_marker'],
    'expected': 'marker',
    'confidence': 'medium',
    'reason': 'test JNAP probe',
}

MULTIPART_PROBE = {
    'mode': 'multipart',
    'method': 'POST',
    'path': '/flupl/restore',
    'content_type': 'multipart/form-data; boundary=----m60boundary',
    'body_template': (
        '------m60boundary\r\n'
        'Content-Disposition: form-data; name="module"; filename="{payload}"\r\n'
        'Content-Type: application/octet-stream\r\n\r\nABC\r\n'
        '------m60boundary--\r\n'
    ),
    'payload_kind': 'command_substitution',
    'payload': '`touch${IFS}x`.bin',
    'control_body': (
        '------m60boundary\r\n'
        'Content-Disposition: form-data; name="module"; filename="safe.bin"\r\n'
        'Content-Type: application/octet-stream\r\n\r\nABC\r\n'
        '------m60boundary--\r\n'
    ),
    'markers': ['/tmp/www3/x'],
    'expected': 'marker',
    'confidence': 'high',
    'reason': 'flupl restore filename reachability with uid login cookie',
    'pre_requests': [{
        'method': 'POST',
        'path': '/DHMAPI/',
        'headers': {'Content-Type': 'text/xml; charset=UTF-8', 'API-Action': 'Login'},
        'body': '<Login><Action>request</Action></Login>',
        'cookie_name': 'uid',
        'cookie_from_body': '<Cookie>([^<]+)</Cookie>',
    }],
}


def case(name, *, server='accepted', hb=1402, ha=1402, logs='', markers=None, error=''):
    return {
        'name': name,
        'path': '/goform/formWlSiteSurvey',
        'method': 'POST',
        'body': '',
        'markers': [],
        'server_status': server,
        'health_before': {'bytes': hb, 'error': ''},
        'response': {'bytes': 0, 'error': ''},
        'health_after': {'bytes': ha, 'error': error},
        'markers_present': markers or {},
        'process_logs': logs,
    }


class TestCveMappingValidation(unittest.TestCase):
    def test_valid_mapping(self):
        result = validate_cve_mapping(MAPPING, 'CVE-2026-12806')
        self.assertEqual(result['function'], 'formWlSiteSurvey')
        self.assertEqual(result['parameters'], ['selSSID'])
        self.assertEqual(result['vulnerability_type'], 'buffer_overflow')

    def test_missing_or_invalid_fields_are_rejected(self):
        broken = dict(MAPPING)
        broken.pop('endpoint')
        with self.assertRaises(ValueError):
            validate_cve_mapping(broken)
        broken = dict(MAPPING, endpoint='http://evil.example/goform')
        with self.assertRaises(ValueError):
            validate_cve_mapping(broken)
        broken = dict(MAPPING, parameters=[])
        with self.assertRaises(ValueError):
            validate_cve_mapping(broken)
        with self.assertRaises(ValueError):
            validate_cve_mapping(MAPPING, 'CVE-2026-12807')

    def test_jnap_action_mapping_is_explicit_and_controlled(self):
        result = validate_cve_mapping(JNAP_MAPPING, 'CVE-2026-155219')
        self.assertEqual(result['mode'], 'jnap')
        self.assertEqual(result['endpoint_type'], 'jnap_action')
        self.assertEqual(result['action'], 'nodes/setup/StopBlinkingNodeLed')
        self.assertEqual(result['endpoint'], JNAP_ENDPOINT)
        with self.assertRaises(ValueError):
            validate_cve_mapping(dict(JNAP_MAPPING, endpoint='http://evil.example/jnap/x'))
        with self.assertRaises(ValueError):
            validate_cve_mapping(dict(JNAP_MAPPING, endpoint=JNAP_ENDPOINT + '/../x'))


class TestProbeValidation(unittest.TestCase):
    def test_long_a_probe_materializes_trigger_and_keeps_control(self):
        probe = validate_probe(PROBE, MAPPING)
        self.assertEqual(len(probe['payload']), 2048)
        self.assertTrue(probe['trigger_body'].endswith('A' * 2048))
        self.assertEqual(probe['control_body'], PROBE['control_body'])
        self.assertNotIn('{payload}', probe['trigger_body'])
        self.assertEqual(probe['expected'], 'crash')

    def test_payload_and_control_constraints(self):
        with self.assertRaises(ValueError):
            validate_probe(dict(PROBE, payload_length=0), MAPPING)
        with self.assertRaises(ValueError):
            validate_probe(dict(PROBE, control_body='done=1&selSSID={payload}'), MAPPING)
        with self.assertRaises(ValueError):
            validate_probe(dict(PROBE, expected='marker'), MAPPING)
        with self.assertRaises(ValueError):
            validate_probe(dict(PROBE, markers=['/etc/passwd']), MAPPING)
        self.assertTrue(validate_probe(
            dict(PROBE, payload_kind='command_substitution', payload='x; id;',
                 expected='marker', markers=['/tmp/pilot_marker']), MAPPING)['markers'])

    def test_control_marker_and_literal_probe(self):
        marker_probe = validate_probe(
            dict(PROBE, payload_kind='literal', payload='A' * 512,
                 expected='unknown'), MAPPING)
        self.assertEqual(len(marker_probe['payload']), 512)
        self.assertEqual(marker_probe['trigger_body'].count('A' * 512), 1)

    def test_empty_command_payload_uses_marker_fallback(self):
        probe = validate_probe(
            dict(PROBE, payload_kind='command_substitution', payload='',
                 markers=['/tmp/fallback_marker'], expected='marker'),
            MAPPING)
        self.assertEqual(probe['payload'], '$(touch /tmp/fallback_marker)')
        self.assertIn('$(touch /tmp/fallback_marker)', probe['trigger_body'])

    def test_control_can_use_a_safe_health_path(self):
        probe = validate_probe(
            dict(PROBE, control_path='/main.html', control_method='GET',
                 control_body=''), MAPPING)
        self.assertEqual(probe['control_path'], '/main.html')
        self.assertEqual(probe['control_method'], 'GET')
        with self.assertRaises(ValueError):
            validate_probe(dict(PROBE, control_path='http://evil.example/'), MAPPING)

    def test_jnap_probe_materializes_json_body(self):
        probe = validate_probe(JNAP_PROBE, JNAP_MAPPING)
        self.assertEqual(probe['mode'], 'jnap')
        self.assertEqual(probe['action'], JNAP_ENDPOINT)
        self.assertEqual(probe['path'], '/JNAP/')
        self.assertEqual(json.loads(probe['trigger_body'])['delayTimer'],
                         '0; touch /tmp/pilot_jnap_marker;')
        self.assertEqual(json.loads(probe['control_body'])['delayTimer'], 0)
        quoted = validate_probe(
            dict(JNAP_PROBE, body_template='{"delayTimer": "{payload_json}"}'),
            JNAP_MAPPING)
        self.assertEqual(json.loads(quoted['trigger_body'])['delayTimer'],
                         '0; touch /tmp/pilot_jnap_marker;')
        normalized = validate_probe(
            dict(JNAP_PROBE, payload='"0; touch /tmp/pilot_jnap_marker;"'),
            JNAP_MAPPING)
        self.assertEqual(normalized['payload'], '0; touch /tmp/pilot_jnap_marker;')

    def test_jnap_probe_rejects_bad_json_and_action(self):
        with self.assertRaises(ValueError):
            validate_probe(dict(JNAP_PROBE, body_template='{"delayTimer": {payload_json}'),
                           JNAP_MAPPING)
        with self.assertRaises(ValueError):
            validate_probe(dict(JNAP_PROBE, action='http://evil.example/jnap/x'),
                           JNAP_MAPPING)
        with self.assertRaises(ValueError):
            validate_probe(dict(JNAP_PROBE, path='/other'), JNAP_MAPPING)

    def test_multipart_probe_and_pre_request(self):
        probe = validate_probe(MULTIPART_PROBE, MAPPING)
        self.assertEqual(probe['mode'], 'multipart')
        self.assertIn('filename="`touch${IFS}x`.bin"', probe['trigger_body'])
        self.assertEqual(probe['pre_requests'][0]['cookie_name'], 'uid')
        self.assertEqual(probe['pre_requests'][0]['cookie_from_body'],
                         '<Cookie>([^<]+)</Cookie>')
        self.assertNotIn('{payload}', probe['control_body'])
        with self.assertRaises(ValueError):
            validate_probe(dict(MULTIPART_PROBE, content_type='application/json'), MAPPING)
        with self.assertRaises(ValueError):
            validate_probe(dict(MULTIPART_PROBE, pre_requests=[{
                'method': 'POST', 'path': '/DHMAPI/', 'cookie_name': 'uid',
                'cookie_from_body': '('}]), MAPPING)


class TestDynamicClassification(unittest.TestCase):
    def test_three_crashes_with_healthy_control(self):
        doc = {'results': [
            case('control'),
            case('trigger-1', ha=0, logs='caught SIGSEGV, dumping core\nqemu: uncaught target signal 6 (Aborted)', error='Connection refused'),
            case('trigger-2', ha=0, logs='caught SIGSEGV, dumping core', error='Connection refused'),
            case('trigger-3', ha=0, logs='caught SIGSEGV, dumping core', error='Connection refused'),
        ]}
        result = classify_dynamic(doc)
        self.assertEqual(result['verdict'], 'dynamic_crash_confirmed')
        self.assertEqual(result['trigger_crashes'], 3)
        self.assertTrue(result['control_ok'])

    def test_control_failure_is_unverified(self):
        doc = {'results': [
            case('control', ha=0, error='Connection refused'),
            case('trigger-1', ha=0, logs='caught SIGSEGV', error='Connection refused'),
        ]}
        self.assertEqual(classify_dynamic(doc)['verdict'], 'dynamic_unverified')

    def test_marker_is_confirmed_without_crash(self):
        doc = {'results': [
            case('control'),
            case('trigger-1', markers={'/tmp/marker': True}),
        ]}
        self.assertEqual(classify_dynamic(doc)['verdict'], 'dynamic_marker_confirmed')

    def test_healthy_trigger_is_no_crash(self):
        doc = {'results': [case('control'), case('trigger-1'), case('trigger-2')]}
        self.assertEqual(classify_dynamic(doc)['verdict'], 'dynamic_no_crash')

    def test_missing_or_failed_server_is_unverified(self):
        doc = {'results': [case('control', server='missing_result'), case('trigger-1', server='missing_result')]}
        self.assertEqual(classify_dynamic(doc)['verdict'], 'dynamic_unverified')
        self.assertEqual(classify_dynamic({})['verdict'], 'dynamic_unverified')

    def test_blocking_dos_confirmed_with_recovery(self):
        results = [{
            'name': f'blocking-dos-{index}', 'kind': 'blocking_dos',
            'server_status': 'accepted', 'health_before': {'bytes': 200},
            'health_during': {'bytes': 0, 'error': 'TimeoutError: timed out'},
            'health_after': {'bytes': 200}, 'raw_request_bytes': 90,
            'hold_seconds': 1.5, 'process_logs': '',
        } for index in (1, 2, 3)]
        result = classify_dynamic({'results': results})
        self.assertEqual(result['verdict'], 'dynamic_dos_confirmed')
        self.assertEqual(result['recovered_cases'], 3)

    def test_blocking_dos_without_recovery_is_unverified(self):
        results = [{
            'name': f'blocking-dos-{index}', 'kind': 'blocking_dos',
            'server_status': 'accepted', 'health_before': {'bytes': 200},
            'health_during': {'bytes': 0, 'error': 'TimeoutError: timed out'},
            'health_after': {'bytes': 0, 'error': 'ConnectionRefusedError'},
            'raw_request_bytes': 90, 'hold_seconds': 1.5,
        } for index in (1, 2, 3)]
        result = classify_dynamic({'results': results})
        self.assertEqual(result['verdict'], 'dynamic_unverified')

    def test_blocking_dos_not_observed(self):
        results = [{
            'name': 'blocking-dos-1', 'kind': 'blocking_dos',
            'server_status': 'accepted', 'health_before': {'bytes': 200},
            'health_during': {'bytes': 200}, 'health_after': {'bytes': 200},
        }]
        self.assertEqual(classify_dynamic({'results': results})['verdict'],
                         'dynamic_no_crash')

    def test_jnap_schema_rejection_is_recorded_as_no_crash(self):
        control = dict(case('control'), response={'bytes': 50, 'error': '',
                                                   'body': '{"result": "OK"}'})
        results = [control]
        for index in (1, 2, 3):
            item = case(f'trigger-{index}')
            item.update({
                'kind': 'jnap',
                'response': {'bytes': 120, 'error': '',
                             'body': '{"result":"_ErrorInvalidInput",'
                                     '"error":"Invalid string member value for delayTimer"}'},
            })
            results.append(item)
        result = classify_dynamic({'results': results})
        self.assertEqual(result['verdict'], 'dynamic_no_crash')
        self.assertEqual(result['schema_rejected_cases'], 3)
        self.assertIn('schema rejected', result['reason'])
        self.assertTrue(result['cases'][0]['schema_rejected'])


class TestLuaStudy(unittest.TestCase):
    CANDIDATE = {
        'file': 'usr/local/lib/lua/5.1/setup.lua',
        'line': 535,
        'sink': 'os.execute',
        'function': {'name': '_M.stopBlinkingNodeLed', 'line': 528},
        'fields': [{'field': 'delayTimer', 'line': 532,
                    'text': 'if input.delayTimer then'}],
        'format': {'line': 535, 'text': 'os.execute(cmd:format(delay))'},
        'sink_text': 'local rc = os.execute(_M.CMD_STOP_PUB_BLINK_NODE_LED:format(delay))',
        'confidence': 'high',
    }

    def test_summary_binds_lua_candidate_to_jnap_action(self):
        mapping = validate_cve_mapping(JNAP_MAPPING, 'CVE-2026-155219')
        summary = lua_study.summarize(mapping, [self.CANDIDATE])
        self.assertEqual(summary['mode'], 'lua')
        self.assertEqual(summary['decision'], 'lua_candidate')
        self.assertEqual(summary['chains'], 1)
        handler = summary['handlers'][0]
        self.assertEqual(handler['action'], JNAP_ENDPOINT)
        self.assertEqual(handler['fields'][0]['field'], 'delayTimer')
        self.assertTrue(any('JNAP action' in step for step in handler['chain']))

    def test_unmatched_lua_candidate_is_not_bound(self):
        mapping = validate_cve_mapping(JNAP_MAPPING, 'CVE-2026-155219')
        other = dict(self.CANDIDATE, function={'name': '_M.otherHandler', 'line': 1})
        summary = lua_study.summarize(mapping, [other])
        self.assertEqual(summary['decision'], 'no_lua_candidate')
        self.assertEqual(summary['chains'], 0)


class TestRawCveMapping(unittest.TestCase):
    RAW = {
        'cve_id': 'CVE-2025-2958', 'vendor': 'TRENDnet', 'product': 'TEW-818DRU',
        'version': '1.0.14.6', 'mode': 'blocking_dos',
        'endpoint': '/b000000000000000.00000000',
        'vulnerability_type': 'denial_of_service', 'authentication': 'not_required',
        'expected': 'blocking_dos', 'health_path': '/login.asp', 'hold_seconds': 1.5,
        'confidence': 'high', 'evidence': ['GET /b000000000000000.00000000'],
    }

    def test_reference_loader_and_raw_mapping(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'CVE-2025-2958.txt').write_text(
                'GET /b000000000000000.00000000\nsecond GET /login.asp times out', encoding='utf-8')
            (root / 'CVE-2025-2958.poc').write_bytes(b'GET /b000000000000000.00000000\r\n\r\n')
            reference = load_cve_references('CVE-2025-2958', root)
            self.assertIn('CVE-2025-2958.poc', reference['files'])
            self.assertEqual(reference['poc_text'], 'GET /b000000000000000.00000000\r\n\r\n')
            mapping = validate_raw_cve_mapping(self.RAW, 'CVE-2025-2958', reference)
            self.assertEqual(mapping['mode'], 'blocking_dos')
            self.assertEqual(mapping['raw_request'], reference['poc_text'])
            self.assertEqual(mapping['hold_seconds'], 1.5)

    def test_reference_loader_ignores_other_cves(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'CVE-2025-9999.txt').write_text('other', encoding='utf-8')
            self.assertEqual(load_cve_references('CVE-2025-2958', root)['files'], [])


class TestNvdReferenceFallback(unittest.TestCase):
    def _agent(self, root):
        db = root / 'nvd.sqlite3'
        connection = sqlite3.connect(db)
        connection.execute('create table cves (cve_id text, description text)')
        connection.execute('insert into cves values (?, ?)',
                           ('CVE-2024-0001', 'known description'))
        connection.commit()
        connection.close()
        references = root / 'references'
        references.mkdir()
        (references / 'CVE-2026-155219.txt').write_text(
            'NVD analysis: JNAP StopBlinkingNodeLed', encoding='utf-8')
        agent = FirmwareAgent(
            {}, root / 'out', cve='CVE-2026-155219', nvd_db=db,
            cve_reference_dir=references)
        return agent, references

    def test_cached_cve_still_wins(self):
        with tempfile.TemporaryDirectory() as temp:
            agent, _ = self._agent(Path(temp))
            agent.cve = 'CVE-2024-0001'
            self.assertEqual(agent.lookup_nvd(), 'known description')

    def test_missing_cve_falls_back_to_local_reference(self):
        with tempfile.TemporaryDirectory() as temp:
            agent, _ = self._agent(Path(temp))
            self.assertIn('StopBlinkingNodeLed', agent.lookup_nvd())

    def test_missing_cve_and_reference_raises(self):
        with tempfile.TemporaryDirectory() as temp:
            agent, references = self._agent(Path(temp))
            (references / 'CVE-2026-155219.txt').unlink()
            with self.assertRaises(ValueError):
                agent.lookup_nvd()


class TestBinaryAndAdapterHelpers(unittest.TestCase):
    def test_function_lookup_name_extracts_ida_symbol(self):
        self.assertEqual(
            function_lookup_name('flupl Module Upload Handler (sub_34C90 in /usr/bin/httpd)'),
            'sub_34C90')
        self.assertEqual(function_lookup_name('formWlSiteSurvey'), 'formWlSiteSurvey')

    def test_detect_web_binary_prefers_known_name_and_accepts_requested(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'bin').mkdir()
            (root / 'usr' / 'sbin').mkdir(parents=True)
            (root / 'bin' / 'webs').write_bytes(b'\x7fELFSYNTHETIC')
            (root / 'usr' / 'sbin' / 'httpd').write_bytes(b'\x7fELFSYNTHETIC')
            self.assertEqual(detect_web_binary(root).name, 'webs')
            self.assertEqual(detect_web_binary(root, 'usr/sbin/httpd').name, 'httpd')
            (root / 'bin' / 'webs').write_bytes(b'not an elf')
            with self.assertRaises(FileNotFoundError):
                detect_web_binary(root / 'missing')

    def test_adapter_auth_and_host_sources(self):
        adapter = {
            'actions': [
                {'steps': [{'kind': 'copy_host_file',
                            'args': {'src': '/home/vboxuser/fw/dev/mtdblock0', 'dst': '/dev/mtdblock0'}},
                           {'kind': 'http_request',
                            'args': {'auth': {'type': 'basic', 'username': 'admin', 'password': '1234'}}}]},
                {'steps': [{'kind': 'copy_host_file',
                            'args': {'src': '/usr/bin/qemu-mipsel-static', 'dst': '/qemu-mipsel-static'}}]},
            ]
        }
        self.assertEqual(auth_from_adapter(adapter), 'admin:1234')
        self.assertEqual(allow_host_sources(adapter), ['/home/vboxuser/fw/dev/'])
        string_auth_adapter = {
            'actions': [{'steps': [{'kind': 'http_request',
                                    'args': {'auth': 'admin:1234'}}]}]
        }
        self.assertEqual(auth_from_adapter(string_auth_adapter), 'admin:1234')
        self.assertEqual(_host_source_allowlist(adapter), ['/home/vboxuser/fw/dev/'])
        self.assertEqual(auth_from_adapter({}), '')
        tew_adapter = {
            'actions': [{'steps': [
                {'kind': 'wait_port', 'args': {'host': '192.168.10.1', 'port': 80}},
                {'kind': 'http_request', 'args': {'host': '192.168.10.1', 'port': 80}},
            ]}]
        }
        self.assertEqual(adapter_host_port(tew_adapter), ('192.168.10.1', 80))
        self.assertEqual(adapter_host_port({}), ('127.0.0.1', 80))

    def test_orchestrator_can_be_constructed_without_side_effects(self):
        with tempfile.TemporaryDirectory() as temp:
            agent_run = FirmwareAgent({}, Path(temp) / 'out', no_dynamic=True)
            self.assertEqual(agent_run.job['status'], 'running')
            self.assertFalse((Path(temp) / 'out' / 'job.json').exists())


class TestAutopilotBatch(unittest.TestCase):
    def test_parse_cve_list_dedupes_and_supports_files(self):
        self.assertEqual(
            parse_cve_list('CVE-2026-155219,CVE-2025-5606', 'CVE-2026-155219'),
            ['CVE-2026-155219', 'CVE-2025-5606'])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'cves.txt'
            path.write_text('# batch\nCVE-2025-5606\nCVE-2026-155219, CVE-2025-5606\n',
                            encoding='utf-8')
            self.assertEqual(parse_cve_list(cve_file=path),
                             ['CVE-2025-5606', 'CVE-2026-155219'])
        with self.assertRaises(ValueError):
            parse_cve_list('not-a-cve')

    def test_batch_requested_detection(self):
        class Args:
            cve = None
            cves = None
            cve_file = None

        args = Args()
        self.assertFalse(batch_requested(args))
        args.cves = 'CVE-2026-155219,CVE-2025-5606'
        self.assertTrue(batch_requested(args))
        self.assertTrue(batch_requested(args, 'autopilot-batch'))

    def test_static_cache_reuses_scan_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            cache = Path(temp) / 'cache'
            cache.mkdir()
            (cache / 'multi-scan.json').write_text(json.dumps({
                'classes': ['sink', 'lua'],
                'results': {
                    'source-sink': {'class': 'source-sink', 'candidates': 3},
                    'lua-script': {'class': 'lua-script',
                                   'candidates': [{'file': 'a.lua'}]},
                },
            }), encoding='utf-8')
            (cache / 'multi-scan_lua.json').write_text('{"candidates": []}',
                                                       encoding='utf-8')
            agent = FirmwareAgent({}, Path(temp) / 'out', static_cache=cache)
            agent.stage_static_scan()
            stage = agent.job['stages']['static_scan']
            self.assertTrue(stage.get('cached'))
            self.assertEqual(agent.job['static_scan']['candidates'], 3)
            self.assertEqual(agent.job['static_scan']['lua_candidates'], 1)
            self.assertTrue((Path(temp) / 'out' / 'multi-scan_lua.json').is_file())

if __name__ == '__main__':
    unittest.main()

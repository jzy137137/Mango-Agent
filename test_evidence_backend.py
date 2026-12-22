"""Tests for the IDA backend abstraction and precomputed evidence pack."""
import json
import tempfile
import unittest
from pathlib import Path

import agent


def _key(method, params):
    return (method + '|' + json.dumps(params, sort_keys=True, ensure_ascii=False,
                                       separators=(',', ':')))


class TestEvidencePackBackend(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pack_path = Path(self.tmp.name) / 'pack.json'
        self.pack = {
            'schema': 'ida-evidence-pack/1',
            'metadata': {'sha256': 'a' * 64, 'path': 'C:/fixture/httpd', 'module': 'httpd'},
            'responses': {
                _key('decompile_function', {'address': '0x1000'}): 'int f(void){return 0;}',
                _key('get_function_by_address', {'address': '0x1000'}):
                    {'address': '0x1000', 'name': 'seed_fn', 'size': '0x20'},
                _key('get_function_by_name', {'name': 'seed_fn'}):
                    {'address': '0x1000', 'name': 'seed_fn', 'size': '0x20'},
                _key('list_functions', {'offset': 0, 'count': 30}):
                    {'data': [{'address': '0x1000', 'name': 'seed_fn', 'size': '0x20'}],
                     'next_offset': None},
                _key('list_strings', {'offset': 0, 'count': 30}):
                    {'data': [{'address': '0x2000', 'length': 10, 'string': 'secret-key'},
                              {'address': '0x2010', 'length': 8, 'string': 'password'}],
                     'next_offset': None},
            },
            'strings': [
                {'address': '0x2000', 'length': 10, 'string': 'secret-key'},
                {'address': '0x2010', 'length': 8, 'string': 'password'},
            ],
        }
        self.pack_path.write_text(json.dumps(self.pack), encoding='utf-8')

    def test_factory_selects_backend(self):
        mcp_config = {'ida_url': 'http://127.0.0.1:1/mcp', 'timeout_seconds': 1}
        self.assertIsInstance(agent.create_ida(mcp_config), agent.IDA)
        pack_config = {'ida_backend': 'evidence_pack', 'ida_pack_path': str(self.pack_path)}
        backend = agent.create_ida(pack_config)
        self.assertIsInstance(backend, agent.EvidencePackBackend)
        self.assertEqual(backend.metadata()['module'], 'httpd')
        with self.assertRaises(ValueError):
            agent.create_ida({'ida_backend': 'does-not-exist'})

    def test_missing_pack_or_bad_schema_fails_closed(self):
        with self.assertRaises(ValueError):
            agent.create_ida({'ida_backend': 'evidence_pack'})
        with self.assertRaises(ValueError):
            agent.create_ida({'ida_backend': 'evidence_pack',
                              'ida_pack_path': str(Path(self.tmp.name) / 'missing.json')})
        bad = Path(self.tmp.name) / 'bad.json'
        bad.write_text(json.dumps({'schema': 'other/1', 'metadata': {}, 'responses': {}}),
                       encoding='utf-8')
        with self.assertRaises(ValueError):
            agent.create_ida({'ida_backend': 'evidence_pack', 'ida_pack_path': str(bad)})

    def test_execute_serves_precomputed_responses(self):
        backend = agent.create_ida({'ida_backend': 'evidence_pack',
                                    'ida_pack_path': str(self.pack_path)})
        self.assertEqual(backend.execute('decompile', {'address': '0x1000'}),
                         'int f(void){return 0;}')
        self.assertEqual(backend.execute('function_at', {'address': '0x1000'})['name'], 'seed_fn')
        self.assertEqual(backend.execute('function_by_name', {'name': 'seed_fn'})['address'], '0x1000')
        functions = backend.execute('functions', {'offset': 0, 'count': 30})
        self.assertEqual(functions['data'][0]['name'], 'seed_fn')
        strings = backend.execute('strings', {'query': 'pass'})
        self.assertEqual([item['string'] for item in strings['data']], ['password'])

    def test_missing_rpc_fails_closed(self):
        backend = agent.create_ida({'ida_backend': 'evidence_pack',
                                    'ida_pack_path': str(self.pack_path)})
        with self.assertRaises(RuntimeError) as ctx:
            backend.execute('callers', {'address': '0x1000'})
        self.assertIn('evidence pack missing RPC', str(ctx.exception))

    def test_canonical_key_matches_export_key_format(self):
        params = {'function_address': '0x1000'}
        self.assertEqual(agent.EvidencePackBackend._key('get_callers', params),
                         'get_callers|{"function_address":"0x1000"}')


if __name__ == '__main__':
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path

import agent


class GhidraDumpBackendTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        (d / 'metadata.json').write_text(json.dumps({
            'path': 'x', 'module': 'x', 'base': '0x1000', 'size': '0x100',
            'sha256': 'a' * 64}, ensure_ascii=False), encoding='utf-8')
        (d / 'functions.json').write_text(json.dumps([
            {'address': '0x1010', 'name': 'foo', 'size': '0x10'},
            {'address': '0x1020', 'name': 'reg', 'size': '0x20'},
            {'address': '0x1050', 'name': 'bar', 'size': '0x10'},
        ]), encoding='utf-8')
        (d / 'strings.json').write_text(json.dumps([
            {'address': '0x1000', 'length': 8, 'string': '/goform/x'},
            {'address': '0x1008', 'length': 5, 'string': 'hello'},
        ]), encoding='utf-8')
        (d / 'xrefs.json').write_text(json.dumps({
            '0x1010': [{'address': '0x1040', 'type': 'code',
                        'function': {'address': '0x1020', 'name': 'reg', 'size': '0x20'}}],
            '0x1050': [{'address': '0x1041', 'type': 'code',
                        'function': {'address': '0x1020', 'name': 'reg', 'size': '0x20'}}],
        }), encoding='utf-8')
        (d / 'decompile.json').write_text(json.dumps({
            '0x1010': {'name': 'foo', 'code': 'void foo() {\n  sprintf(buf, "%s", x);\n}'},
        }), encoding='utf-8')
        (d / 'memory.bin').write_bytes(bytes(range(256)) * 1)
        self.d = d
        self.backend = agent.GhidraDumpBackend({
            'ghidra_dump_path': str(d), 'timeout_seconds': 5,
            'ida_backend': 'ghidra_dump', 'chain_engine': 'statement'})

    def tearDown(self):
        self.tmp.cleanup()

    def test_metadata_and_functions(self):
        self.assertEqual(self.backend.metadata()['sha256'], 'a' * 64)
        self.assertEqual(self.backend.execute('function_by_name', {'name': 'foo'})['address'], '0x1010')
        self.assertEqual(self.backend.execute('function_at', {'address': '0x1014'})['name'], 'foo')
        self.assertEqual(self.backend.execute('function_by_name', {'name': 'FUN_00001010'})['name'], 'foo')
        page = self.backend.execute('functions', {'offset': 0, 'count': 2})
        self.assertEqual(len(page['data']), 2)
        self.assertEqual(page['next_offset'], 2)

    def test_strings_and_xrefs(self):
        page = self.backend.execute('strings', {'query': 'goform'})
        self.assertEqual(page['data'][0]['address'], '0x1000')
        refs = self.backend.execute('xrefs', {'address': '0x1010'})
        self.assertEqual(refs[0]['function']['name'], 'reg')
        callers = self.backend.execute('callers', {'address': '0x1010'})
        self.assertEqual(callers[0]['name'], 'reg')
        callees = self.backend.execute('callees', {'address': '0x1020'})
        self.assertEqual({c['name'] for c in callees}, {'foo', 'bar'})

    def test_decompile_and_info(self):
        code = self.backend.execute('decompile', {'address': '0x1010'})
        self.assertIn('sprintf', code)
        info = self.backend.execute('decompiler_info', {'address': '0x1010'})
        self.assertEqual([l['text'] for l in info['lines']][1], '  sprintf(buf, "%s", x);')
        # missing decompile fails closed (like evidence pack)
        with self.assertRaises(RuntimeError):
            self.backend.execute('decompile', {'address': '0x1020'})

    def test_read_memory_bytes(self):
        raw = self.backend.rpc('read_memory_bytes', {'memory_address': '0x1000', 'size': 4})
        self.assertEqual(raw, '00 01 02 03')
        self.assertEqual(self.backend.rpc('read_memory_bytes', {'memory_address': '0x2000', 'size': 4}), '')


if __name__ == '__main__':
    unittest.main()

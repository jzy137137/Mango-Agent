import unittest
from unittest import mock

from agent_layer import analysis_tools


class FakeIDA:
    def __init__(self, code):
        self.code = code

    def execute(self, tool, args):
        if tool == 'strings':
            return {'data': [{'address': '0x4cd46c', 'length': 6, 'string': args['query']}]}
        if tool == 'xrefs':
            if args['address'] == '0x4cd46c':
                return [{'address': '0x48a144', 'type': 'data',
                         'function': {'address': '0x48a0b8', 'name': 'fromAdvSetLanip'}},
                        {'address': '0x4337ec', 'type': 'data',
                         'function': {'address': '0x433464', 'name': 'main'}}]
            return []
        if tool == 'decompile':
            if args['address'] == '0x48a0b8':
                return self.code
            return 'int main(void) { GetValue("lan.ip", buf); }'
        if tool == 'entry_role':
            return {'role': {'role': 'handler', 'via': 'data-table-ref:0x437be0'}}
        raise AssertionError(tool)


class ConfigWritePathTest(unittest.TestCase):
    def test_finds_setvalue_writer_with_role_and_request_api(self):
        code = ('void fromAdvSetLanip(undefined4 param_1)\n{\n'
                '  uVar1 = websGetVar(param_1, "lanIp", "0");\n'
                '  SetValue("lan.ip", uVar1);\n}\n')
        with mock.patch.object(analysis_tools.entry_chain, 'role',
                               return_value={'role': 'handler', 'via': 'data-table-ref'}):
            r = analysis_tools.execute(FakeIDA(code), 'config_write_path', {'key': 'lan.ip'})
        self.assertEqual(r['writer_count'], 1)
        w = r['writers'][0]
        self.assertEqual(w['name'], 'fromAdvSetLanip')
        self.assertTrue(w['is_handler'])
        self.assertEqual(w['role']['role'], 'handler')
        self.assertIn('websGetVar', w['request_apis'])
        self.assertTrue(any('SetValue("lan.ip"' in line for line in w['set_lines']))

    def test_skips_functions_without_exact_key_setter(self):
        r = analysis_tools.execute(FakeIDA('GetValue("lan.ip", buf);'), 'config_write_path',
                                   {'key': 'lan.ip'})
        self.assertEqual(r['writer_count'], 0)
        self.assertEqual(r['writers'], [])


if __name__ == '__main__':
    unittest.main()

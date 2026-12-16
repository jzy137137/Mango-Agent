"""Unit checks for fwmap detail shaping and address normalization."""
import importlib.util
import unittest
from pathlib import Path

PLUGIN_PATH = Path(__file__).parent / 'plugins' / 'fwmap' / 'plugin.py'
SPEC = importlib.util.spec_from_file_location('fwmap_plugin_for_test', PLUGIN_PATH)
FW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FW)


class TestFwmapDetail(unittest.TestCase):
    def test_address_normalization(self):
        self.assertEqual(FW._norm_addr('00484d7c'), '0x484d7c')
        self.assertEqual(FW._norm_addr('0x00484D7C'), '0x484d7c')
        self.assertEqual(FW._norm_addr('0040c9e0'), '0x40c9e0')
        self.assertEqual(FW._norm_addr('data'), 'data')
        self.assertEqual(FW._norm_addr(''), '')

    def test_m2_detail_truncates_and_normalizes(self):
        raw = {'strategy': 'strcmp-chain', 'endpoints': [
            {'uri': '/a', 'refs': [{'at': '00484d7c', 'in': 'FUN_00484be0'}],
             'handler': '', 'handler_name': '', 'strategy': 'inventory', 'confidence': 'low'},
            {'uri': '/b', 'refs': [{'at': '00433f14', 'in': 'FUN_00433be4'}],
             'handler': '', 'handler_name': 'handlerB', 'strategy': 'strcmp-chain', 'confidence': 'high'},
        ]}
        detail = FW._m2_detail(raw)
        self.assertEqual(detail['total_endpoints'], 2)
        first = detail['endpoints'][0]
        self.assertEqual(first['address'], '0x484d7c')
        self.assertEqual(first['function'], 'FUN_00484be0')
        self.assertEqual(first['refs'][0]['at'], '0x484d7c')
        self.assertEqual(detail['address_space'], 'ghidra')
        self.assertIn('address_note', detail)

    def test_m3_detail_keeps_sources_and_sinks(self):
        raw = {'summary': {'funcs': 1, 'with_both': 1}, 'candidates': [
            {'function': 'FUN_0040c9e0', 'address': '0040c9e0',
             'sources': [{'api': 'websGetVar', 'param': 'x', 'at': '0040cd50', 'weak': False}],
             'sinks': [{'api': 'strcpy', 'category': 'bof', 'at': '0040ca3c'}]},
        ]}
        detail = FW._m3_detail(raw)
        self.assertEqual(detail['total_candidates'], 1)
        candidate = detail['candidates'][0]
        self.assertEqual(candidate['address'], '0x40c9e0')
        self.assertEqual(candidate['sources'][0]['at'], '0x40cd50')
        self.assertEqual(candidate['sinks'][0]['api'], 'strcpy')
        self.assertEqual(candidate['source_count'], 1)
        self.assertEqual(candidate['sink_count'], 1)

    def test_auth_detail_includes_auth_status(self):
        raw = {'summary': {'protected': 0, 'unprotected': 1, 'unknown': 0, 'total': 1},
               'endpoints': [
                   {'uri': '/x', 'refs': [{'at': '00484d7c', 'in': 'FUN_00484be0'}],
                    'handler': '', 'handler_name': 'formX', 'strategy': 'strcmp-chain',
                    'confidence': 'high', 'auth': {'status': 'unprotected', 'reason': ''}}]}
        detail = FW._auth_detail(raw)
        row = detail['endpoints'][0]
        self.assertEqual(row['address'], '0x484d7c')
        self.assertEqual(row['auth']['status'], 'unprotected')
        self.assertEqual(detail['summary_counts']['unprotected'], 1)


if __name__ == '__main__':
    unittest.main()

"""Tests for fwmap full-triage normalization."""
import importlib.util
import json
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parent / 'plugins' / 'fwmap' / 'plugin.py'
spec = importlib.util.spec_from_file_location('fwmap_plugin', PLUGIN)
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)


class TestFwmapTriage(unittest.TestCase):
    def test_manifest_registers_triage(self):
        manifest = json.loads((PLUGIN.parent / 'manifest.json').read_text(encoding='utf-8'))
        names = {tool['name'] for tool in manifest['tools']}
        self.assertIn('triage', names)
        self.assertIn('run', names)

    def test_triage_normalization_keeps_fwmap_conclusions(self):
        report = {
            'stats': {'oneline': 'fwmap summary', 'chains': 2, 'kept': 1,
                      'confirmed': 1, 'known': 0, 'unprotected': 2, 'exec': 0},
            'binaries': [{
                'path': 'bin/httpd', 'role': 'http_server', 'arch': 'MIPS',
                'size': 100, 'endpoints': 2, 'chains': 1, 'chain_list': [
                    {'function': 'formA', 'address': '0001000', 'sink': 'strcpy',
                     'sink_category': 'bof', 'source_api': 'FUN_0002000',
                     'source_param': 'p', 'verdict': 'keep', 'confidence': 'high'},
                    {'function': 'formB', 'address': '0003000', 'sink': 'doSystemCmd',
                     'sink_category': 'ci', 'verdict': 'demoted'},
                ],
                'agent_rows': [{
                    'chain': {'function': 'formA', 'sink': 'strcpy',
                              'sink_category': 'bof'},
                    'judge': {'verdict': 'CONFIRMED', 'reason': 'chain confirmed'},
                    'samples': 3, 'agree': 1.0,
                }],
                'auth_summary': {'unprotected': 2},
            }],
        }
        result = plugin._normalize_triage(report, 'out', {'llm': False, 'verify': False})
        self.assertEqual(result['evidence_class'], 'external_report')
        self.assertFalse(result['hint_only'])
        self.assertEqual(result['content_mode'], 'complete')
        self.assertEqual(result['result']['conclusions']['kept'], 1)
        self.assertEqual(result['result']['conclusions']['confirmed'], 1)
        findings = result['result']['findings']
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['function'], 'formA')
        self.assertEqual(findings[0]['address'], '0x1000')
        self.assertEqual(findings[0]['conclusion'], 'confirmed')
        self.assertEqual(findings[0]['llm_verdict'], 'CONFIRMED')
        self.assertIn('report_json', result['artifacts'])


if __name__ == '__main__':
    unittest.main()

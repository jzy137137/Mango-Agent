"""Tests for the one-command tool verification helper."""
import json
import tempfile
import unittest
from pathlib import Path

from tools import verify_tool


def _report():
    return {
        'stats': {'oneline': 'synthetic', 'chains': 1, 'kept': 1, 'confirmed': 0,
                  'known': 0, 'unprotected': 1, 'exec': 0, 'elapsed': 1.0},
        'binaries': [{
            'path': 'bin/httpd', 'role': 'http_server', 'arch': 'MIPS', 'size': 1,
            'endpoints': 1, 'chains': 1, 'chain_list': [{
                'function': 'formA', 'address': '0001000', 'sink': 'strcpy',
                'sink_category': 'bof', 'verdict': 'keep', 'confidence': 'low'}],
            'agent_rows': [], 'auth_summary': {'unprotected': 1},
        }],
    }


class TestVerifyTool(unittest.TestCase):
    def test_fwmap_card_and_direct_args(self):
        config = verify_tool.load_config('fwmap')
        self.assertEqual(config['complete_tool'], 'plugin.fwmap.triage')
        self.assertEqual(config['evidence_class'], 'external_report')
        args = verify_tool.build_direct_args(config, 'C:/rootfs', 'C:/out')
        self.assertEqual(args[:2], ['triage', 'C:/rootfs'])
        self.assertIn('--no-llm', args)
        self.assertIn('--no-verify', args)

    def test_verify_reports_matches_identical_direct_and_plugin(self):
        compare = verify_tool._load_module('compare_fwmap_triage', verify_tool.COMPARE_PATH)
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            direct = folder / 'report.json'
            plugin = folder / 'plugin.json'
            direct.write_text(json.dumps(_report()), encoding='utf-8')
            payload = {'ok': True, 'content_mode': 'complete',
                       'evidence_class': 'external_report',
                       'result': verify_tool._load_module(
                           'fwmap_plugin_verify', verify_tool.PLUGIN_PATH)._triage_findings(_report())}
            plugin.write_text(json.dumps(payload), encoding='utf-8')
            result = verify_tool.verify_reports(direct, plugin, compare)
            self.assertTrue(result['match'], result['diffs'])
            self.assertEqual(result['reference']['findings'], 1)


if __name__ == '__main__':
    unittest.main()

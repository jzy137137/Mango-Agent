"""Tests for the onboarded firmware-auditor plugin, recipe and index entries."""
import json
import tempfile
import unittest
from pathlib import Path

from agent_layer import plugin_scaffold
from plugin_system import PluginRegistry

ROOT = Path(__file__).parent
SANDBOX_PY = Path(r'D:\chatgpt\tool-sandbox\firmware-auditor\.venv\Scripts\python.exe')


class TestFirmwareAuditorPlugin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PluginRegistry()

    def test_plugin_registered_as_hint_only_tools(self):
        self.assertEqual(self.registry.errors, [])
        self.assertIn('plugin.firmware-auditor.scan', self.registry.tools)
        self.assertIn('plugin.firmware-auditor.list_analyzers', self.registry.tools)
        manifest = json.loads((ROOT / 'plugins' / 'firmware-auditor' / 'manifest.json')
                              .read_text(encoding='utf-8'))
        self.assertEqual(manifest['id'], 'firmware-auditor')
        self.assertEqual(manifest['source']['commit'],
                         'cc6e25ef5f98777dbf04e36ca9767e26f198d82d')

    def test_recipe_adapter_and_index_agree(self):
        recipe = json.loads((ROOT / 'recipes' / 'firmware-auditor.json')
                            .read_text(encoding='utf-8'))
        adapter = json.loads((ROOT / 'recipes' / 'firmware-auditor-adapter.json')
                             .read_text(encoding='utf-8'))
        plugin_scaffold.validate_spec(adapter)
        self.assertEqual(adapter['id'], recipe['tool'])
        self.assertEqual(recipe['commit'], adapter['commit'])
        index = {item['id']: item for item in json.loads(
            (ROOT / 'plugins' / 'toolsearch' / 'index.json').read_text(encoding='utf-8'))['tools']}
        entry = index['firmware-auditor']
        self.assertEqual(entry['repo'], adapter['repo'])
        self.assertEqual(entry['local_status'], 'validated_in_sandbox')
        self.assertTrue(entry['integrated'])
        fwsift = index['fwsift']
        self.assertEqual(fwsift['local_status'], 'validated_in_sandbox')
        self.assertFalse(fwsift['integrated'])

    @unittest.skipUnless(SANDBOX_PY.exists(), 'firmware-auditor sandbox venv not present')
    def test_scan_envelope_is_hint_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'etc').mkdir()
            (root / 'etc' / 'passwd').write_text(
                'root:x:0:0:root:/root:/bin/sh\n', encoding='utf-8')
            (root / 'etc' / 'shadow').write_text(
                'root::0:0:99999:7:::\n', encoding='utf-8')
            result = self.registry.execute(
                'plugin.firmware-auditor.scan', {'rootfs': tmp})['result']
            self.assertTrue(result['ok'])
            self.assertTrue(result['hint_only'])
            self.assertEqual(result['evidence_class'], 'tool_reported')
            self.assertEqual(result['provenance'], 'firmware-auditor')
            payload = result.get('result') or {}
            self.assertIn('summary', payload)
            self.assertEqual(payload['summary'].get('errors'), 0)

    @unittest.skipUnless(SANDBOX_PY.exists(), 'firmware-auditor sandbox venv not present')
    def test_list_analyzers_tool_returns_text(self):
        result = self.registry.execute(
            'plugin.firmware-auditor.list_analyzers', {})['result']
        self.assertTrue(result['ok'])
        self.assertTrue(result['hint_only'])
        raw = (result.get('result') or {}).get('raw') or ''
        self.assertIn('binary_hardening', raw)
        self.assertIn('filesystem_hygiene', raw)

    def test_supported_cannot_cite_only_firmware_auditor_hint(self):
        import agent
        state = {'evidence': [
            {'id': 'E0001', 'ok': True, 'tool': 'plugin.firmware-auditor.scan',
             'result': {'plugin': 'firmware-auditor', 'tool': 'scan',
                        'result': {'ok': True, 'hint_only': True,
                                   'evidence_class': 'tool_reported'}}},
        ]}
        with self.assertRaises(ValueError):
            agent.validate_finish(
                {'status': 'supported', 'summary': 'x',
                 'evidence': [{'id': 'E0001', 'claim': 'from plugin scan'}],
                 'missing_evidence': [], 'next_steps': []}, state)


if __name__ == '__main__':
    unittest.main()

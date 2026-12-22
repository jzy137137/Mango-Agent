"""Tests for the onboarded fwsift plugin (PyPI prevalidated candidate)."""
import json
import tempfile
import unittest
from pathlib import Path

from agent_layer import plugin_scaffold
from plugin_system import PluginRegistry

ROOT = Path(__file__).parent
SANDBOX_EXE = Path(r'D:\chatgpt\tool-sandbox\fwsift\.venv\Scripts\fwsift.exe')


class TestFwsiftPlugin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PluginRegistry()

    def test_plugin_registered_as_hint_only_tools(self):
        self.assertEqual(self.registry.errors, [])
        self.assertIn('plugin.fwsift.scan', self.registry.tools)
        self.assertIn('plugin.fwsift.version', self.registry.tools)
        manifest = json.loads((ROOT / 'plugins' / 'fwsift' / 'manifest.json')
                              .read_text(encoding='utf-8'))
        self.assertEqual(manifest['id'], 'fwsift')
        self.assertIn('86b0e9f555ffa2cb2b4e9b273bd65dadf5e6672cc2b5344a7c8c4f6a3e837509',
                      manifest['source']['commit'])

    def test_recipe_adapter_index_and_prevalidated_evidence_agree(self):
        recipe = json.loads((ROOT / 'recipes' / 'fwsift.json').read_text(encoding='utf-8'))
        adapter = json.loads((ROOT / 'recipes' / 'fwsift-adapter.json')
                             .read_text(encoding='utf-8'))
        plugin_scaffold.validate_spec(adapter)
        self.assertEqual(adapter['id'], 'fwsift')
        evidence = json.loads((ROOT / 'bench' / 'tool-search-validation-20261222.json')
                              .read_text(encoding='utf-8'))
        candidates = {item['id']: item for item in evidence['candidates']}
        self.assertEqual(candidates['fwsift']['status'], 'smoke_passed')
        self.assertTrue(recipe.get('prevalidated'))
        index = {item['id']: item for item in json.loads(
            (ROOT / 'plugins' / 'toolsearch' / 'index.json').read_text(encoding='utf-8'))['tools']}
        self.assertEqual(index['fwsift']['local_status'], 'validated_in_sandbox')
        self.assertTrue(index['fwsift']['integrated'])

    @unittest.skipUnless(SANDBOX_EXE.exists(), 'fwsift sandbox venv not present')
    def test_scan_envelope_is_hint_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'etc').mkdir()
            (root / 'etc' / 'passwd').write_text(
                'root:x:0:0:root:/root:/bin/sh\n', encoding='utf-8')
            (root / 'etc' / 'shadow').write_text(
                'root::0:0:99999:7:::\n', encoding='utf-8')
            result = self.registry.execute('plugin.fwsift.scan', {'rootfs': tmp})['result']
            self.assertTrue(result['ok'])
            self.assertTrue(result['hint_only'])
            self.assertEqual(result['evidence_class'], 'tool_reported')
            self.assertEqual(result['provenance'], 'fwsift')
            payload = result.get('result') or {}
            self.assertIn('summary', payload)
            self.assertIn('critical', payload['summary'])

    @unittest.skipUnless(SANDBOX_EXE.exists(), 'fwsift sandbox venv not present')
    def test_version_tool_returns_raw_text(self):
        result = self.registry.execute('plugin.fwsift.version', {})['result']
        self.assertTrue(result['ok'])
        self.assertTrue(result['hint_only'])
        self.assertIn('fwsift 0.2.0', str((result.get('result') or {}).get('raw') or ''))


if __name__ == '__main__':
    unittest.main()

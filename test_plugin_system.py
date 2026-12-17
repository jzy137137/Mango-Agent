"""Tests for manifest plugins and the fwmap adapter registration."""
import json
import tempfile
import unittest
from pathlib import Path

from plugin_system import PluginRegistry


class TestPluginSystem(unittest.TestCase):
    def test_fwmap_manifest_registers_tools(self):
        registry = PluginRegistry()
        self.assertIn('fwmap', registry.plugins)
        self.assertIn('plugin.fwmap.doctor', registry.tools)
        self.assertIn('plugin.fwmap.scan', registry.tools)
        self.assertIn('plugin.fwmap.check', registry.tools)
        self.assertIn('plugin.fwmap.knowledge', registry.tools)
        self.assertIn('plugin.fwmap.routes', registry.tools)
        self.assertIn('plugin.fwmap.m2', registry.tools)
        self.assertIn('plugin.fwmap.m3', registry.tools)
        self.assertIn('plugin.fwmap.auth', registry.tools)
        self.assertIn('plugin.fwmap.run', registry.tools)
        self.assertIn('plugin.fwmap.triage', registry.tools)
        self.assertIn('plugin.binwalk.scan', registry.tools)
        self.assertIn('plugin.binwalk.list_signatures', registry.tools)
        self.assertEqual(registry.errors, [])

    def test_long_running_complete_plugin_timeout_allowed(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            plugin = folder / 'long'
            plugin.mkdir()
            (plugin / 'manifest.json').write_text(json.dumps({
                'schema': 'agent-plugin/1', 'id': 'long', 'name': 'long',
                'entrypoint': 'plugin.py', 'timeout_seconds': 1800,
                'tools': [{'name': 'run', 'description': 'long',
                           'properties': {}, 'required': [], 'max_calls': 1}],
            }), encoding='utf-8')
            (plugin / 'plugin.py').write_text('print("{}")\n', encoding='utf-8')
            registry = PluginRegistry(root=folder)
            self.assertIn('plugin.long.run', registry.tools)
            self.assertEqual(registry.errors, [])

    def test_plugin_reported_failure_becomes_error(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            plugin = folder / 'fail'
            plugin.mkdir()
            (plugin / 'manifest.json').write_text(json.dumps({
                'schema': 'agent-plugin/1', 'id': 'fail', 'name': 'fail',
                'entrypoint': 'plugin.py', 'timeout_seconds': 10,
                'tools': [{'name': 'run', 'description': 'fail',
                           'properties': {}, 'required': [], 'max_calls': 1}],
            }), encoding='utf-8')
            (plugin / 'plugin.py').write_text(
                'import json, sys\n'
                'json.load(sys.stdin)\n'
                'print(json.dumps({"ok": False, "summary": "synthetic failure"}))\n',
                encoding='utf-8')
            registry = PluginRegistry(root=folder)
            with self.assertRaises(RuntimeError) as raised:
                registry.execute('plugin.fail.run', {})
            self.assertIn('synthetic failure', str(raised.exception))


if __name__ == '__main__':
    unittest.main()

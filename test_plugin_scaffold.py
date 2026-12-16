"""Tests for generated plugin scaffolds."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_layer import plugin_scaffold
from plugin_system import PluginRegistry


class TestPluginScaffold(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.fixture = self.root / 'demo_tool.py'
        self.fixture.write_text(
            'import json, sys\n'
            'if "--fail" in sys.argv:\n'
            '    sys.stderr.write("synthetic failure")\n'
            '    sys.exit(3)\n'
            'print(json.dumps({"argv": sys.argv[1:], "status": "ok"}))\n',
            encoding='utf-8')
        self.plugins_root = self.root / 'plugins'
        self.spec = {
            'id': 'demo',
            'name': 'Demo tool adapter',
            'description': 'Generated demo adapter for tests.',
            'repo': 'local://demo',
            'commit': 'deadbeef',
            'timeout_seconds': 10,
            'tools': [
                {
                    'name': 'inspect',
                    'description': 'Echo arguments as JSON.',
                    'properties': {
                        'address': {'type': 'string', 'description': 'address'},
                        'note': {'type': 'string', 'description': 'optional note'},
                    },
                    'required': ['address'],
                    'command': [sys.executable, str(self.fixture), '{address}', '{note}'],
                },
                {
                    'name': 'fail',
                    'description': 'Always fail.',
                    'properties': {},
                    'required': [],
                    'command': [sys.executable, str(self.fixture), '--fail'],
                },
            ],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_dry_run_does_not_write(self):
        report = plugin_scaffold.scaffold(self.spec, self.plugins_root)
        self.assertEqual(report['status'], 'plan_only')
        self.assertIn('manifest', report['preview'])
        self.assertFalse((self.plugins_root / 'demo').exists())

    def test_generated_plugin_loads_and_runs_without_shell(self):
        report = plugin_scaffold.scaffold(self.spec, self.plugins_root, approve_write=True)
        self.assertEqual(report['status'], 'created')
        registry = PluginRegistry(root=self.plugins_root)
        self.assertEqual(registry.errors, [])
        self.assertIn('plugin.demo.inspect', registry.tools)
        result = registry.execute('plugin.demo.inspect', {
            'address': '0x1234; rm -rf /', 'note': 'hello'})['result']
        self.assertTrue(result['ok'])
        self.assertTrue(result['hint_only'])
        self.assertEqual(result['provenance'], 'demo')
        self.assertEqual(result['source']['commit'], 'deadbeef')
        self.assertEqual(result['result']['argv'], ['0x1234; rm -rf /', 'hello'])

    def test_optional_argument_is_skipped(self):
        plugin_scaffold.scaffold(self.spec, self.plugins_root, approve_write=True)
        registry = PluginRegistry(root=self.plugins_root)
        result = registry.execute('plugin.demo.inspect', {'address': '0x42'})['result']
        self.assertEqual(result['result']['argv'], ['0x42'])

    def test_external_failure_becomes_plugin_error(self):
        plugin_scaffold.scaffold(self.spec, self.plugins_root, approve_write=True)
        registry = PluginRegistry(root=self.plugins_root)
        with self.assertRaises(RuntimeError):
            registry.execute('plugin.demo.fail', {})

    def test_existing_target_is_not_overwritten(self):
        target = self.plugins_root / 'demo'
        target.mkdir(parents=True)
        (target / 'keep.txt').write_text('keep', encoding='utf-8')
        report = plugin_scaffold.scaffold(self.spec, self.plugins_root, approve_write=True)
        self.assertEqual(report['status'], 'refused_existing_target')
        self.assertEqual((target / 'keep.txt').read_text(encoding='utf-8'), 'keep')

    def test_invalid_spec_is_rejected(self):
        bad = dict(self.spec, id='Bad Name')
        with self.assertRaises(ValueError):
            plugin_scaffold.validate_spec(bad)

    def test_complete_mode_returns_absorbable_envelope(self):
        tool = {
            'name': 'run', 'description': 'Run the complete fixture.',
            'properties': {'address': {'type': 'string', 'description': 'address'}},
            'required': ['address'],
            'command': [sys.executable, str(self.fixture), '{address}'],
        }
        spec = dict(self.spec, id='complete_demo', mode='complete', tools=[tool],
                    summary_field='status',
                    environment={'static': 'passed', 'dynamic': 'not_run'},
                    artifacts={'report': 'report.json'}, limits=['fixture only'])
        plugin_scaffold.scaffold(spec, self.plugins_root, approve_write=True)
        registry = PluginRegistry(root=self.plugins_root)
        result = registry.execute('plugin.complete_demo.run', {'address': '0x1'})['result']
        self.assertTrue(result['ok'])
        self.assertTrue(result['hint_only'])
        self.assertEqual(result['content_mode'], 'complete')
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['summary'], 'ok')
        self.assertEqual(result['environment'], {'static': 'passed', 'dynamic': 'not_run'})
        self.assertEqual(result['artifacts'], {'report': 'report.json'})
        self.assertEqual(result['limits'], ['fixture only'])
        self.assertEqual(result['result']['argv'], ['0x1'])

    def test_complete_mode_summary_is_optional(self):
        tool = {
            'name': 'run', 'description': 'Run the complete fixture.',
            'properties': {}, 'required': [],
            'command': [sys.executable, str(self.fixture), 'x'],
        }
        spec = dict(self.spec, id='complete_nosum', mode='complete', tools=[tool])
        plugin_scaffold.scaffold(spec, self.plugins_root, approve_write=True)
        registry = PluginRegistry(root=self.plugins_root)
        result = registry.execute('plugin.complete_nosum.run', {})['result']
        self.assertEqual(result['content_mode'], 'complete')
        self.assertEqual(result['status'], 'completed')
        self.assertNotIn('summary', result)

    def test_complete_mode_requires_one_tool(self):
        spec = dict(self.spec, mode='complete')
        with self.assertRaises(ValueError):
            plugin_scaffold.validate_spec(spec)
        bad = dict(self.spec, tools=[dict(self.spec['tools'][0], command=['tool', '{missing}'])])
        with self.assertRaises(ValueError):
            plugin_scaffold.validate_spec(bad)


if __name__ == '__main__':
    unittest.main()

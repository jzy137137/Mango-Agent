"""End-to-end fixture: validate -> scaffold -> registry -> hint-only result."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_layer import plugin_scaffold, tool_validation
from plugin_system import PluginRegistry


class TestToolPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / 'demo-repo'
        self.repo.mkdir()
        subprocess.run(['git', 'init', '-b', 'main'], cwd=self.repo,
                       capture_output=True, check=True)
        subprocess.run(['git', '-C', str(self.repo), 'config', 'user.name', 'test'],
                       capture_output=True, check=True)
        subprocess.run(['git', '-C', str(self.repo), 'config', 'user.email', 'test@example.com'],
                       capture_output=True, check=True)
        self.fixture = self.repo / 'tool.py'
        self.fixture.write_text(
            'import json, sys\nprint(json.dumps({"argv": sys.argv[1:], "status": "ok"}))\n',
            encoding='utf-8')
        subprocess.run(['git', '-C', str(self.repo), 'add', '.'], capture_output=True, check=True)
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-m', 'fixture v1'],
                       capture_output=True, check=True)
        self.commit = subprocess.run(
            ['git', '-C', str(self.repo), 'rev-parse', 'HEAD'],
            capture_output=True, text=True, check=True).stdout.strip()

    def tearDown(self):
        self.tmp.cleanup()

    def test_validate_then_scaffold_then_call(self):
        entry = {'id': 'demo', 'name': 'Demo', 'repo': str(self.repo),
                 'license': 'MIT', 'safety': 'local_read_only_static'}
        validation = tool_validation.validate_candidate(
            entry, sandbox_root=self.root / 'sandbox', commit=self.commit,
            smoke_command=f'"{sys.executable}" tool.py 0x1234',
            approve_clone=True, approve_run=True)
        self.assertEqual(validation['status'], 'smoke_passed')
        spec = {
            'id': 'demo',
            'name': 'Demo adapter',
            'description': 'Generated from validated fixture.',
            'repo': str(self.repo),
            'commit': validation['commit'],
            'timeout_seconds': 10,
            'tools': [{
                'name': 'inspect',
                'description': 'Echo address.',
                'properties': {'address': {'type': 'string', 'description': 'address'}},
                'required': ['address'],
                'command': [sys.executable, str(self.fixture), '{address}'],
            }],
        }
        scaffold = plugin_scaffold.scaffold(
            spec, self.root / 'plugins', approve_write=True)
        self.assertEqual(scaffold['status'], 'created')
        registry = PluginRegistry(root=self.root / 'plugins')
        self.assertEqual(registry.errors, [])
        result = registry.execute('plugin.demo.inspect', {'address': '0x1234'})['result']
        self.assertTrue(result['ok'])
        self.assertTrue(result['hint_only'])
        self.assertEqual(result['provenance'], 'demo')
        self.assertEqual(result['source']['commit'], self.commit)
        self.assertEqual(result['result']['argv'], ['0x1234'])
        self.assertEqual(result['result']['status'], 'ok')


if __name__ == '__main__':
    unittest.main()

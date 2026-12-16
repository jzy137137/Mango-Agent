"""Tests for controlled candidate-tool validation."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_layer import tool_validation


class TestToolValidation(unittest.TestCase):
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
        (self.repo / 'tool.py').write_text('import json\nprint(json.dumps({"ok": True}))\n',
                                           encoding='utf-8')
        subprocess.run(['git', '-C', str(self.repo), 'add', '.'], capture_output=True, check=True)
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-m', 'v1'],
                       capture_output=True, check=True)
        self.commit = subprocess.run(
            ['git', '-C', str(self.repo), 'rev-parse', 'HEAD'],
            capture_output=True, text=True, check=True).stdout.strip()
        self.entry = {
            'id': 'demo', 'name': 'Demo tool', 'repo': str(self.repo),
            'license': 'MIT', 'safety': 'local_read_only_static',
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_plan_is_dry_run_and_creates_nothing(self):
        sandbox = self.root / 'sandbox'
        plan = tool_validation.validate_candidate(self.entry, sandbox_root=sandbox)
        self.assertEqual(plan['status'], 'plan_only')
        self.assertTrue(plan['requires']['approve_clone'])
        self.assertFalse((sandbox / 'demo').exists())
        self.assertIn('not a security sandbox', ' '.join(plan['warnings']))

    def test_clone_is_refused_without_approval(self):
        sandbox = self.root / 'sandbox'
        report = tool_validation.validate_candidate(
            self.entry, sandbox_root=sandbox, approve_clone=False)
        self.assertEqual(report['status'], 'plan_only')
        self.assertFalse((sandbox / 'demo').exists())

    def test_clone_pin_and_smoke_pass(self):
        sandbox = self.root / 'sandbox'
        command = f'"{sys.executable}" tool.py'
        report = tool_validation.validate_candidate(
            self.entry, sandbox_root=sandbox, commit=self.commit,
            smoke_command=command, approve_clone=True, approve_run=True)
        self.assertEqual(report['status'], 'smoke_passed')
        self.assertEqual(report['commit'], self.commit)
        self.assertTrue(report['pinned'])
        self.assertEqual(report['smoke']['returncode'], 0)
        self.assertTrue((sandbox / 'demo' / 'tool.py').is_file())

    def test_smoke_failure_is_reported(self):
        sandbox = self.root / 'sandbox'
        command = f'"{sys.executable}" -c "import sys; sys.exit(3)"'
        report = tool_validation.validate_candidate(
            self.entry, sandbox_root=sandbox, commit=self.commit,
            smoke_command=command, approve_clone=True, approve_run=True)
        self.assertEqual(report['status'], 'smoke_failed')
        self.assertEqual(report['smoke']['returncode'], 3)

    def test_dynamic_tool_requires_dynamic_approval(self):
        sandbox = self.root / 'sandbox'
        dynamic = dict(self.entry, safety='dynamic_execution_high')
        report = tool_validation.validate_candidate(
            dynamic, sandbox_root=sandbox, commit=self.commit,
            approve_clone=True, approve_run=True)
        self.assertEqual(report['status'], 'refused_dynamic')
        self.assertFalse((sandbox / 'demo').exists())

    def test_existing_nonempty_sandbox_is_not_overwritten(self):
        sandbox = self.root / 'sandbox'
        target = sandbox / 'demo'
        target.mkdir(parents=True)
        (target / 'keep.txt').write_text('keep', encoding='utf-8')
        report = tool_validation.validate_candidate(
            self.entry, sandbox_root=sandbox, commit=self.commit,
            approve_clone=True)
        self.assertEqual(report['status'], 'refused_existing_sandbox')
        self.assertEqual((target / 'keep.txt').read_text(encoding='utf-8'), 'keep')

    def test_index_exposes_selected_candidates(self):
        tools = tool_validation.load_index()
        self.assertIn('binwalk', tools)
        self.assertIn('ghidra', tools)
        self.assertIn('fwmap', tools)


if __name__ == '__main__':
    unittest.main()

"""Tests for one-command tool onboarding."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_layer import tool_onboarding


class TestToolOnboarding(unittest.TestCase):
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
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-m', 'v1'],
                       capture_output=True, check=True)
        self.commit = subprocess.run(
            ['git', '-C', str(self.repo), 'rev-parse', 'HEAD'],
            capture_output=True, text=True, check=True).stdout.strip()
        self.recipe = {
            'tool': {'id': 'demo', 'name': 'Demo', 'repo': str(self.repo),
                     'license': 'MIT', 'safety': 'local_read_only_static'},
            'commit': self.commit,
            'sandbox_root': str(self.root / 'sandbox'),
            'smoke_command': f'"{sys.executable}" tool.py 0x1',
            'adapter_spec': {
                'id': 'demo', 'name': 'Demo adapter',
                'description': 'Generated from onboarding fixture.',
                'repo': str(self.repo), 'commit': self.commit, 'timeout_seconds': 10,
                'tools': [{
                    'name': 'inspect', 'description': 'Echo address.',
                    'properties': {'address': {'type': 'string', 'description': 'address'}},
                    'required': ['address'],
                    'command': [sys.executable, str(self.fixture), '{address}'],
                }],
            },
            'plugin_outdir': str(self.root / 'plugins'),
            'plugin_test': {'tool': 'inspect', 'arguments': {'address': '0x42'}},
            'promote': True,
            'promote_root': str(self.root / 'promoted'),
            'timeout': 30,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_plan_is_dry_run(self):
        plan = tool_onboarding.build_plan(self.recipe)
        self.assertEqual(plan['status'], 'plan_only')
        self.assertTrue(plan['promote'])
        self.assertFalse((self.root / 'sandbox' / 'demo').exists())
        self.assertFalse((self.root / 'plugins' / 'demo').exists())

    def test_one_command_approve_promotes(self):
        report = tool_onboarding.execute_onboarding(self.recipe)
        self.assertEqual(report['status'], 'promoted')
        self.assertEqual(report['validation']['status'], 'smoke_passed')
        self.assertEqual(report['validation']['commit'], self.commit)
        self.assertTrue(report['plugin_test']['ok'])
        self.assertTrue(report['plugin_test']['hint_only'])
        self.assertTrue((self.root / 'plugins' / 'demo' / 'plugin.py').is_file())
        self.assertTrue((self.root / 'promoted' / 'demo' / 'manifest.json').is_file())
        self.assertIn('plugin.demo.inspect', report['promote']['tools'])

    def test_confirm_plan_without_approval_does_nothing(self):
        result = tool_onboarding.confirm_and_execute(
            self.recipe, interactive=False, input_fn=lambda _: 'n', print_fn=lambda *_: None)
        self.assertEqual(result['status'], 'plan_only')
        self.assertFalse((self.root / 'sandbox' / 'demo').exists())

    def test_interactive_decline_does_nothing(self):
        result = tool_onboarding.confirm_and_execute(
            self.recipe, interactive=True, input_fn=lambda _: 'n', print_fn=lambda *_: None)
        self.assertEqual(result['status'], 'plan_only')

    def test_failed_smoke_stops_before_scaffold(self):
        recipe = dict(self.recipe,
                      smoke_command=f'"{sys.executable}" -c "import sys; sys.exit(3)"')
        report = tool_onboarding.execute_onboarding(recipe)
        self.assertEqual(report['status'], 'validation_smoke_failed')
        self.assertFalse((self.root / 'plugins' / 'demo').exists())

    def test_existing_promote_target_is_not_overwritten(self):
        target = self.root / 'promoted' / 'demo'
        target.mkdir(parents=True)
        (target / 'keep.txt').write_text('keep', encoding='utf-8')
        report = tool_onboarding.execute_onboarding(self.recipe)
        self.assertEqual(report['status'], 'promote_refused_existing')
        self.assertEqual((target / 'keep.txt').read_text(encoding='utf-8'), 'keep')
        self.assertFalse((self.root / 'plugins' / 'demo' / 'keep.txt').exists())

    def test_dynamic_tool_requires_separate_approval(self):
        recipe = dict(self.recipe)
        recipe['tool'] = dict(self.recipe['tool'], safety='dynamic_execution_high')
        report = tool_onboarding.execute_onboarding(recipe)
        self.assertEqual(report['status'], 'validation_refused_dynamic')
        self.assertFalse((self.root / 'plugins' / 'demo').exists())

    def test_preflight_runs_and_environment_is_planned(self):
        recipe = dict(self.recipe,
                      environment={'static': 'passed', 'dynamic': 'not_run'},
                      preflight=[f'"{sys.executable}" -c "print(1)"'])
        plan = tool_onboarding.build_plan(recipe)
        self.assertEqual(plan['environment'], {'static': 'passed', 'dynamic': 'not_run'})
        self.assertEqual(len(plan['preflight']), 1)
        report = tool_onboarding.execute_onboarding(recipe)
        self.assertEqual(report['status'], 'promoted')
        self.assertEqual(report['preflight'][0]['returncode'], 0)

    def test_preflight_failure_stops_before_clone(self):
        recipe = dict(self.recipe,
                      preflight=[f'"{sys.executable}" -c "import sys; sys.exit(4)"'])
        report = tool_onboarding.execute_onboarding(recipe)
        self.assertEqual(report['status'], 'preflight_failed')
        self.assertFalse((self.root / 'sandbox' / 'demo').exists())

    def test_complete_mode_onboarding_absorbs_result(self):
        adapter = dict(
            self.recipe['adapter_spec'], mode='complete',
            tools=[self.recipe['adapter_spec']['tools'][0]],
            summary_field='status',
            environment={'static': 'passed', 'dynamic': 'not_run'},
            artifacts={'report': 'report.json'}, limits=['fixture only'])
        recipe = dict(self.recipe, adapter_spec=adapter,
                      plugin_outdir=str(self.root / 'plugins-complete'), promote=False)
        report = tool_onboarding.execute_onboarding(recipe)
        self.assertEqual(report['status'], 'ready_for_review')
        plugin_test = report['plugin_test']
        self.assertTrue(plugin_test['ok'])
        self.assertEqual(plugin_test['content_mode'], 'complete')
        self.assertEqual(plugin_test['status'], 'completed')
        self.assertEqual(plugin_test['environment'], {'static': 'passed', 'dynamic': 'not_run'})
        self.assertEqual(plugin_test['summary'], 'ok')


if __name__ == '__main__':
    unittest.main()

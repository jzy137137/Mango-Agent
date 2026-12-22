"""Tests for prevalidated-evidence onboarding (no clone/smoke rerun)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

from agent_layer import tool_onboarding

ROOT = Path(__file__).parent


class TestPrevalidatedOnboarding(unittest.TestCase):
    def test_accepts_real_fwsift_validation_evidence(self):
        recipe = json.loads((ROOT / 'recipes' / 'fwsift.json').read_text(encoding='utf-8'))
        entry = {'id': 'fwsift', 'name': 'fwsift', 'repo': 'https://example.org/fwsift'}
        result = tool_onboarding._prevalidated_evidence(recipe, ROOT / 'recipes', entry)
        self.assertEqual(result['status'], 'smoke_passed')
        self.assertEqual(result['tool'], 'fwsift')
        self.assertTrue(result['report'].endswith('tool-search-validation-20261222.json'))

    def test_rejects_missing_or_unsmoked_tool(self):
        recipe = json.loads((ROOT / 'recipes' / 'fwsift.json').read_text(encoding='utf-8'))
        with self.assertRaises(ValueError):
            tool_onboarding._prevalidated_evidence(
                {'prevalidated': {'report': recipe['prevalidated']['report'],
                                  'tool': 'not-there'}},
                ROOT / 'recipes', {'id': 'not-there'})
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'bad.json'
            bad.write_text(json.dumps({
                'schema': 'tool-search-validation/1', 'status': 'smoke_passed',
                'candidates': [{'id': 'demo', 'status': 'failed'}]}), encoding='utf-8')
            with self.assertRaises(ValueError):
                tool_onboarding._prevalidated_evidence(
                    {'prevalidated': {'report': str(bad), 'tool': 'demo'}}, tmp, {'id': 'demo'})

    def test_fwsift_plan_marks_prevalidated(self):
        recipe = json.loads((ROOT / 'recipes' / 'fwsift.json').read_text(encoding='utf-8'))
        plan = tool_onboarding.build_plan(recipe, base_dir=ROOT / 'recipes')
        self.assertEqual(plan['status'], 'plan_only')
        self.assertEqual(plan['prevalidated']['status'], 'smoke_passed')
        self.assertEqual(plan['plugin_tools'], ['scan', 'version'])
        self.assertTrue(any('Prevalidated sandbox evidence' in item for item in plan['warnings']))

    def test_execute_skips_validation_and_promotes_after_plugin_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            adapter = {
                'id': 'demo-pre', 'name': 'demo pre', 'description': 'demo',
                'repo': 'https://example.org/demo', 'commit': 'abc123',
                'timeout_seconds': 30, 'mode': 'detail', 'summary': 'demo ok',
                'tools': [{'name': 'ping', 'description': 'ping', 'properties': {},
                           'required': [],
                           'command': [sys.executable, '-c',
                                       'import json;print(json.dumps({"ok": True}))']}],
            }
            adapter_path = root / 'adapter.json'
            adapter_path.write_text(json.dumps(adapter), encoding='utf-8')
            evidence = root / 'evidence.json'
            evidence.write_text(json.dumps({
                'schema': 'tool-search-validation/1', 'status': 'smoke_passed',
                'candidates': [{'id': 'demo-pre', 'status': 'smoke_passed'}]}),
                encoding='utf-8')
            recipe = {
                'tool': {'id': 'demo-pre', 'name': 'demo', 'repo': 'https://example.org/demo',
                         'license': 'MIT', 'safety': 'local_read_only_static'},
                'prevalidated': {'report': str(evidence), 'tool': 'demo-pre'},
                'adapter_spec': str(adapter_path),
                'plugin_test': {'tool': 'ping', 'arguments': {}},
                'sandbox_root': str(root / 'sandbox'),
                'plugin_outdir': str(root / 'out'),
                'promote': False,
            }
            report = tool_onboarding.execute_onboarding(recipe, base_dir=None)
            self.assertEqual(report['status'], 'ready_for_review')
            self.assertEqual(report['validation']['status'], 'prevalidated')
            self.assertTrue(report['plugin_test']['ok'])
            self.assertFalse((root / 'sandbox' / 'demo-pre').exists())


if __name__ == '__main__':
    unittest.main()

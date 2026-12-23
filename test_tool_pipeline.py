import json
import tempfile
import unittest
from pathlib import Path

from agent_layer import tool_pipeline

ROOT = Path(__file__).resolve().parent


def _search(ids):
    return {'candidates': [{'id': cid, 'name': cid, 'repo': f'https://example.invalid/{cid}'}
                           for cid in ids]}


class ToolPipelineTest(unittest.TestCase):
    def test_flatten_candidates_dedupes_offline_online_cards(self):
        result = {
            'candidates': [{'id': 'a', 'name': 'a'}],
            'online': {'new_candidates': [{'name': 'x/tool-b', 'repo': 'https://x/tool-b'}],
                       'candidates': [{'id': 'a', 'name': 'dup'}]},
            'cards': [{'name': 'tool-b', 'repo': 'https://x/tool-b'}],
        }
        candidates = tool_pipeline.candidates_from_search(result)
        ids = [c['id'] for c in candidates]
        self.assertEqual(ids, ['a', 'tool-b'])
        self.assertEqual(candidates[1]['name'], 'x/tool-b')

    def test_select_candidate_requires_tool_id_when_ambiguous(self):
        result = _search(['alpha', 'beta'])
        cand, cands = tool_pipeline.select_candidate(result['candidates'])
        self.assertIsNone(cand)
        self.assertEqual(len(cands), 2)
        cand, _ = tool_pipeline.select_candidate(result['candidates'], 'beta')
        self.assertEqual(cand['id'], 'beta')

    def test_search_multiple_without_id_needs_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['alpha', 'beta'])), encoding='utf-8')
            report = tool_pipeline.run_pipeline(
                {'search_json': str(search), 'out_dir': str(Path(tmp) / 'out')})
            self.assertEqual(report['status'], 'needs_candidate_selection')
            self.assertFalse(report['modified'])
            self.assertIn('alpha', report['next_action'])
            self.assertEqual(report['stages'][-1]['stage'], 'select')

    def test_unapproved_validation_is_plan_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['alpha'])), encoding='utf-8')
            report = tool_pipeline.run_pipeline(
                {'search_json': str(search), 'tool_id': 'alpha',
                 'out_dir': str(Path(tmp) / 'out')})
            self.assertEqual(report['status'], 'validation_plan_only')
            self.assertFalse(report['modified'])
            self.assertEqual([s['status'] for s in report['stages']],
                             ['loaded', 'ok', 'plan_only'])
            self.assertTrue((Path(tmp) / 'out' / 'validation-plan.json').is_file())

    def test_existing_index_candidate_stops_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['fwsift'])), encoding='utf-8')
            report = tool_pipeline.run_pipeline(
                {'search_json': str(search), 'tool_id': 'fwsift',
                 'out_dir': str(Path(tmp) / 'out')})
            self.assertEqual(report['status'], 'already_indexed')
            self.assertFalse(report['modified'])
            # duplicate detection happens before any validation/onboarding stage
            self.assertEqual([s['stage'] for s in report['stages']], ['search', 'select', 'select'])

    def test_prevalidated_recipe_plan_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['fwsift'])), encoding='utf-8')
            report = tool_pipeline.run_pipeline({
                'search_json': str(search), 'tool_id': 'fwsift',
                'allow_indexed': True,
                'validation_report': str(ROOT / 'bench' / 'tool-search-validation-20261222.json'),
                'recipe': str(ROOT / 'recipes' / 'fwsift.json'),
                'out_dir': str(Path(tmp) / 'out')})
            self.assertEqual(report['status'], 'onboarding_plan_only', report)
            self.assertFalse(report['modified'])
            self.assertEqual([s['status'] for s in report['stages']],
                             ['loaded', 'ok', 'prevalidated', 'plan_only'])
            plan = json.loads((Path(tmp) / 'out' / 'onboarding-plan.json').read_text(encoding='utf-8'))
            self.assertEqual(plan['tool']['id'], 'fwsift')
            self.assertTrue(plan['prevalidated'])
            self.assertTrue(plan['promote'])

    def test_approve_onboard_requires_passed_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['alpha'])), encoding='utf-8')
            report = tool_pipeline.run_pipeline({
                'search_json': str(search), 'tool_id': 'alpha',
                'approve_onboard': True, 'out_dir': str(Path(tmp) / 'out')})
            self.assertEqual(report['status'], 'validation_plan_only')
            self.assertFalse(report['modified'])

    def test_prevalidated_without_adapter_spec_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['alpha'])), encoding='utf-8')
            vr = Path(tmp) / 'validation.json'
            vr.write_text(json.dumps({'schema': 'tool-search-validation/1',
                                      'candidates': [{'id': 'alpha', 'status': 'smoke_passed'}]}),
                          encoding='utf-8')
            report = tool_pipeline.run_pipeline({
                'search_json': str(search), 'tool_id': 'alpha',
                'validation_report': str(vr),
                'out_dir': str(Path(tmp) / 'out')})
            self.assertEqual(report['status'], 'blocked_missing_adapter_spec')
            self.assertFalse(report['modified'])

    def test_approved_onboard_calls_execute_only_after_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['alpha'])), encoding='utf-8')
            vr = Path(tmp) / 'validation.json'
            vr.write_text(json.dumps({'schema': 'tool-search-validation/1',
                                      'candidates': [{'id': 'alpha', 'status': 'smoke_passed'}]}),
                          encoding='utf-8')
            calls = {}

            def plan_fn(recipe, base_dir=None):
                calls['plan'] = recipe
                return {'tool': {'id': 'alpha'}, 'dynamic': False, 'indexed': False,
                        'promote': True, 'promote_target': 'x'}

            def execute_fn(recipe, base_dir=None, approve_dynamic=False):
                calls['execute'] = recipe
                return {'status': 'promoted'}

            report = tool_pipeline.run_pipeline({
                'search_json': str(search), 'tool_id': 'alpha',
                'validation_report': str(vr),
                'adapter_spec': str(ROOT / 'recipes' / 'fwsift-adapter.json'),
                'approve_onboard': True,
                'out_dir': str(Path(tmp) / 'out')},
                plan_fn=plan_fn, execute_fn=execute_fn)
            self.assertEqual(report['status'], 'promoted')
            self.assertTrue(report['modified'])
            self.assertIn('plan', calls)
            self.assertIn('execute', calls)
            self.assertEqual(report['stages'][-1]['status'], 'promoted')

    def test_invalid_validation_report_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'bad.json'
            bad.write_text(json.dumps({'schema': 'nope'}), encoding='utf-8')
            search = Path(tmp) / 'search.json'
            search.write_text(json.dumps(_search(['alpha'])), encoding='utf-8')
            report = tool_pipeline.run_pipeline({
                'search_json': str(search), 'tool_id': 'alpha',
                'validation_report': str(bad), 'out_dir': str(Path(tmp) / 'out')})
            self.assertEqual(report['status'], 'invalid_validation_report')
            self.assertFalse(report['modified'])


if __name__ == '__main__':
    unittest.main()

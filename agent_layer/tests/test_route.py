"""Rule-first router checks. All tasks and model drafts are synthetic."""
import argparse
import json
import tempfile
import unittest
from pathlib import Path

import agent
from agent_layer import route


CONFIG = {'max_rounds': 6, 'max_tool_calls': 16}


class TestRoutingRules(unittest.TestCase):
    def test_explicit_workflow_wins(self):
        value = route.plan('随便说点什么', workflow='batch_candidate_review',
                           binary='fw.elf', config=CONFIG)
        self.assertEqual(value['workflow'], 'batch_candidate_review')
        self.assertEqual(value['source'], 'explicit')
        self.assertEqual(value['confidence'], 'high')
        self.assertEqual(value['requires_user_input'], [])

    def test_results_route_to_candidate_review(self):
        value = route.plan('审查已有候选', results='mango.json', config=CONFIG)
        self.assertEqual(value['workflow'], 'candidate_review')
        self.assertEqual(value['results'], 'mango.json')
        self.assertIn('decompile', value['tool_allowlist'])
        self.assertNotIn('functions', value['tool_allowlist'])

    def test_batch_keywords_route_to_batch(self):
        value = route.plan('批量检查所有 system 调用', binary='fw.elf', config=CONFIG)
        self.assertEqual(value['workflow'], 'batch_candidate_review')
        self.assertEqual(value['focus'], 'cmdi')

    def test_explore_keywords_route_to_autonomous(self):
        value = route.plan('自主寻找命令注入', binary='fw.elf', config=CONFIG)
        self.assertEqual(value['workflow'], 'autonomous_static_analysis')
        self.assertEqual(value['focus'], 'cmdi')
        self.assertIsNone(value['requires_user_input'] or None)

    def test_overflow_focus(self):
        value = route.plan('批量检查 strcpy 缓冲区溢出', binary='fw.elf', config=CONFIG)
        self.assertEqual(value['focus'], 'overflow')

    def test_ambiguous_task_needs_input(self):
        value = route.plan('帮我看看', config=CONFIG)
        self.assertIsNone(value['workflow'])
        self.assertEqual(value['confidence'], 'low')
        self.assertTrue(value['requires_user_input'])
        self.assertFalse(route.is_executable(value))

    def test_missing_binary_needs_input(self):
        value = route.plan('自主寻找命令注入', config=CONFIG)
        self.assertEqual(value['workflow'], 'autonomous_static_analysis')
        self.assertTrue(any('--binary' in item for item in value['requires_user_input']))
        self.assertFalse(route.is_executable(value))

    def test_limits_are_clamped_to_config(self):
        value = route.plan('批量检查', binary='fw.elf', max_rounds=99,
                           max_tool_calls=99, config=CONFIG)
        self.assertEqual(value['limits'], {'max_rounds': 6, 'max_tool_calls': 16})
        self.assertTrue(value['adjustments'])


class TestCapabilitiesAndValidation(unittest.TestCase):
    def test_capabilities_exclude_local_execution_from_workflows(self):
        caps = route.capabilities()
        self.assertEqual(caps['mango']['risk'], 'local_execute')
        self.assertEqual(caps['mango']['allowed_workflows'], [])
        for name, meta in route.WORKFLOWS.items():
            self.assertNotIn('mango', meta['tool_allowlist'])
            for tool in meta['tool_allowlist']:
                self.assertEqual(route.TOOL_CAPABILITIES[tool][1], 'read_only')

    def test_tool_escape_is_rejected(self):
        value = route.plan('审查候选', results='mango.json', config=CONFIG)
        value['tool_allowlist'].append('mango')
        with self.assertRaises(route.RouteError):
            route.validate(value, config=CONFIG)

    def test_unknown_workflow_is_rejected(self):
        with self.assertRaises(route.RouteError):
            route.plan('审查候选', workflow='nope', results='x', config=CONFIG)

    def test_apply_to_state_writes_task_and_route(self):
        value = route.plan('批量检查', binary='fw.elf', config=CONFIG)
        state = {'round': 0, 'trajectory': []}
        task = route.apply_to_state(state, value)
        self.assertEqual(task['workflow'], 'batch_candidate_review')
        self.assertEqual(state['route'], value)
        self.assertEqual(state['tool_allowlist'], value['tool_allowlist'])
        self.assertEqual(state['limits'], value['limits'])
        self.assertEqual(state['trajectory'][0]['actor'], 'router')


class TestRouteFiles(unittest.TestCase):
    def test_load_round_trips_a_planned_route(self):
        value = route.plan('批量检查', binary='fw.elf', config=CONFIG)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'route.json'
            path.write_text(json.dumps(value), encoding='utf-8')
            loaded = route.load(path)
        self.assertEqual(loaded['workflow'], 'batch_candidate_review')
        self.assertEqual(loaded['limits'], CONFIG)

    def test_load_rejects_missing_or_bad_file(self):
        with self.assertRaises(route.RouteError):
            route.load('does-not-exist.json')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'route.json'
            path.write_text('{"schema": "wrong"}', encoding='utf-8')
            with self.assertRaises(route.RouteError):
                route.load(path)

    def test_command_route_checks_workflow_and_conflicts(self):
        value = route.plan('批量检查', binary='fw.elf', config=CONFIG)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'route.json'
            path.write_text(json.dumps(value), encoding='utf-8')
            args = argparse.Namespace(route=str(path), tools=None, scope=None)
            self.assertEqual(agent.command_route(
                args, CONFIG, 'batch_candidate_review')['workflow'],
                'batch_candidate_review')
            with self.assertRaises(ValueError):
                agent.command_route(args, CONFIG, 'autonomous_static_analysis')
            args.tools = 'decompile'
            with self.assertRaises(ValueError):
                agent.command_route(args, CONFIG, 'batch_candidate_review')


class TestModelDraft(unittest.TestCase):
    def test_draft_is_used_only_when_rules_are_ambiguous(self):
        calls = []

        def draft(prompt):
            calls.append(prompt)
            return {'schema': 'agent-route/1', 'workflow': 'autonomous_static_analysis',
                    'focus': 'cmdi', 'reason': 'synthetic draft'}

        value = route.plan('帮我看看', binary='fw.elf', config=CONFIG, draft=draft)
        self.assertEqual(value['workflow'], 'autonomous_static_analysis')
        self.assertEqual(value['source'], 'model_draft')
        self.assertEqual(len(calls), 1)
        self.assertIn('Workflows:', calls[0])

        route.plan('批量检查', binary='fw.elf', config=CONFIG, draft=draft)
        self.assertEqual(len(calls), 1)

    def test_draft_cannot_add_tools_or_limits(self):
        def draft(prompt):
            return {'schema': 'agent-route/1', 'workflow': 'batch_candidate_review',
                    'focus': 'overflow', 'reason': 'synthetic',
                    'tool_allowlist': ['mango'],
                    'limits': {'max_rounds': 99, 'max_tool_calls': 99}}

        value = route.plan('帮我看看', binary='fw.elf', config=CONFIG, draft=draft)
        self.assertEqual(value['workflow'], 'batch_candidate_review')
        self.assertEqual(value['tool_allowlist'],
                         list(route.WORKFLOWS['batch_candidate_review']['tool_allowlist']))
        self.assertEqual(value['limits'], CONFIG)
        self.assertEqual(value['focus'], 'overflow')

    def test_invalid_draft_keeps_clarification(self):
        def draft(prompt):
            return {'workflow': 'does_not_exist'}

        value = route.plan('帮我看看', binary='fw.elf', config=CONFIG, draft=draft)
        self.assertIsNone(value['workflow'])
        self.assertTrue(any('模型草案未通过校验' in item
                            for item in value['requires_user_input']))


if __name__ == '__main__':
    unittest.main()

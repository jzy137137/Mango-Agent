import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_layer import cloud_router


ROOT = Path(__file__).resolve().parent


class CloudRouterPlanTest(unittest.TestCase):
    def test_rootfs_task_routes_to_tool_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            route = cloud_router.plan(
                f'请对 {tmp} 做只读安全审计并推荐合适的工具')
            self.assertEqual(route['schema'], 'cloud-route/1')
            self.assertEqual(route['workflow'], 'tool_discovery')
            self.assertEqual(route['entrypoint'], 'tool-discover')
            self.assertEqual(route['rootfs'], tmp)
            self.assertIn(tmp, route['goal'])
            self.assertEqual(route['tool_allowlist'], list(cloud_router.TOOL_DISCOVERY_TOOLS))
            self.assertEqual(route['limits'], {'max_rounds': 4, 'max_tool_calls': 12})
            self.assertEqual(route['requires_user_input'], [])
            self.assertTrue(cloud_router.is_executable(route))
            cloud_router.validate(route, require_executable=True)

    def test_explicit_allow_online_reaches_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            route = cloud_router.plan(
                '找适合 quick-check 的工具并做只读扫描', rootfs=tmp, allow_online=True)
            self.assertTrue(route['allow_online'])
            cmd = cloud_router.build_command(route, python='py', agent_path='agent.py')
            self.assertIn('--allow-online', cmd)
            # fetch is deliberately not exposed through the unified route
            self.assertNotIn('plugin.toolsearch.fetch', route['tool_allowlist'])

    def test_explore_task_with_seed(self):
        route = cloud_router.plan(
            '分析 fromAdvSetLanip (0x53014) 是否存在命令注入', binary=r'D:\fw\httpd.bin',
            focus='cmdi')
        self.assertEqual(route['workflow'], 'autonomous_static_analysis')
        self.assertEqual(route['entrypoint'], 'explore')
        self.assertIn('0x53014', route['seeds'])
        self.assertEqual(route['focus'], 'cmdi')
        self.assertEqual(route['limits'], {'max_rounds': 4, 'max_tool_calls': 12})
        cmd = cloud_router.build_command(
            route, python='py', agent_path='agent.py', config_path='config.json')
        index = cmd.index('explore')
        self.assertEqual(cmd[index + 1], r'D:\fw\httpd.bin')
        self.assertIn('--seed', cmd)
        self.assertIn('0x53014', cmd)
        self.assertIn('--task', cmd)
        self.assertNotIn('--allow-online', cmd)

    def test_binary_with_batch_words_routes_to_batch(self):
        route = cloud_router.plan('批量检查所有危险符号的调用者', binary='x.bin')
        self.assertEqual(route['workflow'], 'batch_candidate_review')
        self.assertEqual(route['entrypoint'], 'batch')
        cmd = cloud_router.build_command(route, python='py', agent_path='agent.py')
        self.assertEqual(cmd[4], 'batch')
        self.assertIn('--objective', cmd)

    def test_results_route_to_candidate_review(self):
        route = cloud_router.plan(
            '复核这个候选是否成立', results='results.json', candidate=2, binary='x.bin')
        self.assertEqual(route['workflow'], 'candidate_review')
        self.assertEqual(route['entrypoint'], 'review')
        cmd = cloud_router.build_command(route, python='py', agent_path='agent.py')
        self.assertIn('review', cmd)
        self.assertIn('--results', cmd)
        self.assertIn('--candidate', cmd)
        self.assertIn('2', cmd)

    def test_candidate_requires_results(self):
        with self.assertRaises(cloud_router.RouteError):
            cloud_router.plan('复核候选', candidate=2, binary='x.bin')

    def test_ambiguous_task_is_not_executable(self):
        route = cloud_router.plan('帮我看看这个情况')
        self.assertIsNone(route['workflow'])
        self.assertTrue(route['requires_user_input'])
        self.assertFalse(cloud_router.is_executable(route))
        with self.assertRaises(cloud_router.RouteError):
            cloud_router.build_command(route, python='py', agent_path='agent.py')
        # dry-run style validation still accepts the clarification object
        cloud_router.validate(route, require_executable=False)

    def test_explicit_workflow_overrides_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            route = cloud_router.plan(
                '分析这个 binary 的漏洞', binary='x.bin', rootfs=tmp,
                workflow='tool-discover')
            self.assertEqual(route['workflow'], 'tool_discovery')
            self.assertEqual(route['source'], 'explicit')

    def test_explore_without_binary_requires_input(self):
        route = cloud_router.plan('分析漏洞', workflow='explore')
        self.assertEqual(route['workflow'], 'autonomous_static_analysis')
        self.assertTrue(any('--binary' in item for item in route['requires_user_input']))
        with self.assertRaises(cloud_router.RouteError):
            cloud_router.build_command(route, python='py', agent_path='agent.py')

    def test_objective_and_config_caps_clamp(self):
        route = cloud_router.plan(
            '审计 rootfs', rootfs=tempfile.gettempdir(), objective='maximum',
            config={'max_rounds': 2, 'max_tool_calls': 3},
            max_rounds=10, max_tool_calls=20)
        self.assertEqual(route['limits'], {'max_rounds': 2, 'max_tool_calls': 3})
        self.assertTrue(any('max_rounds' in note for note in route['adjustments']))
        cloud_router.validate(route, config={'max_rounds': 2, 'max_tool_calls': 3})

    def test_invalid_inputs_raise(self):
        with self.assertRaises(cloud_router.RouteError):
            cloud_router.plan('x', workflow='nope')
        with self.assertRaises(cloud_router.RouteError):
            cloud_router.plan('x', binary='x.bin', objective='turbo')
        with self.assertRaises(cloud_router.RouteError):
            cloud_router.plan('分析 0xZZ', binary='x.bin', seeds=['0xZZ'])
        with self.assertRaises(cloud_router.RouteError):
            cloud_router.plan('', rootfs=tempfile.gettempdir())

    def test_explore_allow_online_adds_search_tool_and_flag(self):
        route = cloud_router.plan('分析漏洞', binary='x.bin', allow_online=True)
        self.assertTrue(route['allow_online'])
        self.assertIn('plugin.toolsearch.search', route['tool_allowlist'])
        cmd = cloud_router.build_command(route, python='py', agent_path='agent.py')
        self.assertIn('--allow-online', cmd)
        cloud_router.validate(route, require_executable=True)

    def test_review_allow_online_is_ignored(self):
        route = cloud_router.plan('复核候选', results='r.json', allow_online=True)
        self.assertFalse(route['allow_online'])
        self.assertTrue(any('allow_online' in note for note in route['adjustments']))

    def test_load_rejects_non_executable(self):
        route = cloud_router.plan('帮我看看')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'route.json'
            path.write_text(json.dumps(route, ensure_ascii=False), encoding='utf-8')
            with self.assertRaises(cloud_router.RouteError):
                cloud_router.load(path)


class CloudAgentCliTest(unittest.TestCase):
    def test_dry_run_prints_route_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'),
                 '--config', str(ROOT / 'config.json'),
                 'cloud-agent', f'请对 {tmp} 做只读审计并推荐工具',
                 '--rootfs', tmp, '--dry-run'],
                cwd=str(ROOT), capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr[-800:])
            payload = json.loads(result.stdout)
            self.assertEqual(payload['schema'], 'cloud-route/1')
            self.assertEqual(payload['workflow'], 'tool_discovery')
            self.assertNotIn('Run directory:', result.stdout)


if __name__ == '__main__':
    unittest.main()

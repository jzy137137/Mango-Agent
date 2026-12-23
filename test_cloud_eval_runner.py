import json
import tempfile
import unittest
from pathlib import Path

from tools import run_cloud_eval as runner

ROOT = Path(__file__).resolve().parent


class CloudEvalRunnerTest(unittest.TestCase):
    def test_eval_set_is_present_and_has_expectations(self):
        data = json.loads((ROOT / 'bench' / 'cloud-agent-eval-20261223.json').read_text(encoding='utf-8'))
        tasks = data['tasks']
        self.assertGreaterEqual(len(tasks), 5)
        self.assertIn('C1-tool-discover-rootfs-audit', [t['id'] for t in tasks])
        for task in tasks:
            self.assertIn('expects', task)
            self.assertIn('task', task)
        self.assertEqual({t['expects']['workflow'] for t in tasks},
                         {'tool_discovery', 'autonomous_static_analysis'})

    def test_build_eval_command_passes_router_inputs(self):
        task = {
            'task': '分析 fromAdvSetLanip (0x53014) 是否存在命令注入',
            'binary': 'x.bin', 'seeds': ['0x53014'], 'focus': 'cmdi',
            'objective': 'fast', 'max_rounds': 4, 'max_tools': 12,
        }
        cmd = runner.build_eval_command(task, 'config.json', run_dir='out')
        self.assertIn('cloud-agent', cmd)
        self.assertEqual(cmd[cmd.index('cloud-agent') + 1], task['task'])
        self.assertIn('--binary', cmd)
        self.assertIn('--seed', cmd)
        self.assertIn('0x53014', cmd)
        self.assertIn('--run-dir', cmd)

    def test_tool_discovery_command_passes_rootfs(self):
        task = {'task': '审计 rootfs', 'rootfs': r'D:\rootfs', 'objective': 'fast',
                'max_rounds': 3, 'max_tools': 6, 'allow_online': True}
        cmd = runner.build_eval_command(task, 'config.json')
        self.assertIn('--rootfs', cmd)
        self.assertIn('--allow-online', cmd)
        self.assertNotIn('--allow-online', runner.build_eval_command(
            {'task': 'x', 'rootfs': r'D:\rootfs'}, 'config.json'))

    def test_collect_metrics_from_synthetic_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            state = {
                'status': 'completed', 'round': 2, 'tool_calls': 2,
                'metrics': {'elapsed_seconds': 12.3, 'failed_tool_calls': 0},
                'evidence': [
                    {'tool': 'plugin.toolsearch.search', 'args': {'online': False}, 'ok': True},
                    {'tool': 'plugin.fwsift.scan', 'args': {}, 'ok': True},
                ],
                'trajectory': [
                    {'actor': 'gate', 'action': 'rejected'},
                    {'actor': 'program', 'action': 'executed'},
                ],
                'review': {'status': 'insufficient_evidence',
                           'tool_recommendations': [{'tool': 'plugin.fwsift.scan', 'used': True}],
                           'findings': []},
            }
            (d / 'state.json').write_text(json.dumps(state), encoding='utf-8')
            for name in ('model-request-1.json', 'model-request-2.json'):
                (d / name).write_text('{}', encoding='utf-8')
            for name in ('model-response-1.json', 'model-response-2.json',
                         'model-response-2-repair.json'):
                (d / name).write_text('{}', encoding='utf-8')
            task = {'expects': {
                'workflow': 'tool_discovery', 'completed': True,
                'allowed_review_statuses': ['insufficient_evidence', 'supported'],
                'min_recommendations': 1,
                'tools_any': ['plugin.fwsift.scan', 'plugin.firmware-auditor.scan'],
            }}
            info = runner.collect_metrics(d, task, {'workflow': 'tool_discovery'})
            self.assertEqual(info['status'], 'completed')
            self.assertEqual(info['model_requests'], 2)
            self.assertEqual(info['json_repairs'], 1)
            self.assertEqual(info['json_valid_rate_first_pass'], 0.5)
            self.assertEqual(info['gate_rejections'], 1)
            self.assertEqual(info['recommendations_n'], 1)
            self.assertTrue(info['all_checks_pass'])
            self.assertEqual(info['checks_passed'], info['checks_total'])
            self.assertEqual(info['online_search_requests'], 0)

            summary = runner.summarize([{'status': 'completed', 'checks_passed': 5,
                                         'checks_total': 5, 'all_checks_pass': True,
                                         'model_requests': 2, 'tool_calls': 2,
                                         'json_repairs': 1, 'json_valid_rate_first_pass': 0.5,
                                         'seconds_wall': 13.0, 'online_search_requests': 0,
                                         'online_fetch_requests': 0, 'failed_tools': 0,
                                         'gate_rejections': 1, 'recommendations_n': 1,
                                         'findings_n': 0}])
            self.assertEqual(summary['completed'], 1)
            self.assertEqual(summary['model_requests_total'], 2)
            self.assertEqual(summary['json_valid_rate_mean'], 0.5)

    def test_render_markdown(self):
        record = {'created_at': '2026-12-23 14:20', 'label': 'test', 'tasks_file': 'x', 'config': 'c',
                  'summary': {'tasks': 1, 'completed': 1},
                  'runs': [{'task_id': 'C1', 'route': {'workflow': 'tool_discovery'},
                            'status': 'completed', 'rounds': 2, 'tool_calls': 2,
                            'model_requests': 2, 'failed_tools': 0, 'json_repairs': 0,
                            'review_status': 'insufficient_evidence', 'findings_n': 0,
                            'recommendations_n': 1, 'seconds': 10.0, 'checks': {'completed': True}}]}
        md = runner.render_markdown(record)
        self.assertIn('Cloud Agent Eval', md)
        self.assertIn('C1', md)
        self.assertIn('completed=True', md) if False else None
        self.assertIn('completed=✓', md)


if __name__ == '__main__':
    unittest.main()

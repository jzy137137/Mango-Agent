"""UI dispatch and Windows command parsing; no model, IDA or Mango processes run."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import launcher


class TestLauncher(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=launcher.ROOT)
        self.root = Path(self.temp.name)
        self.folder = self.root / 'chosen results with spaces'
        self.folder.mkdir()
        self.path = self.folder / 'cmdi_results.json'
        self.data = {'closures': [
            {'sink': {'function': 'SYNTHETIC_A', 'ins_addr': '0x1000'}},
            {'sink': {'function': 'SYNTHETIC_B', 'ins_addr': '0x2000'}}]}
        self.path.write_text(json.dumps(self.data), encoding='utf-8')
        self.print_patch = patch('builtins.print')
        self.print_patch.start()

    def tearDown(self):
        self.print_patch.stop()
        self.temp.cleanup()

    def test_windows_paths_quotes_and_equals_are_preserved(self):
        for line in [r'list --results "D:\a b\cmdi_results.json"',
                     r"list --results 'D:\a b\cmdi_results.json'"]:
            self.assertEqual(launcher.command_args(line), ['list', '--results', r'D:\a b\cmdi_results.json'])
        self.assertEqual(launcher.command_args(r'list --results=D:\firmware\result.json'),
                         ['list', r'--results=D:\firmware\result.json'])
        self.assertEqual(launcher.command_args(r'list --results="D:\a b\result.json"'),
                         ['list', r'--results=D:\a b\result.json'])
        self.assertEqual(launcher.command_args(r'batch D:\firmware\httpd --task "检查 输入 # 与过滤"')[-1],
                         '检查 输入 # 与过滤')

    def test_direct_review_requires_explicit_results_and_candidate(self):
        for line in ['list', 'review', 'review --results file.json',
                     'review --candidate 2', 'list --results=', 'list --results']:
            with self.assertRaises(ValueError):
                launcher.command_args(line)
        self.assertEqual(launcher.command_args('review --results file.json --candidate 2 --mode api'),
                         ['review', '--results', 'file.json', '--candidate', '2', '--mode', 'api'])
        self.assertEqual(launcher.command_args('review --help'), ['review', '--help'])

    def test_agent_prefix_and_config_are_supported(self):
        for prefix in ['', 'agent.py ', 'python agent.py ', 'python -X utf8 agent.py ']:
            self.assertEqual(launcher.command_args(prefix + 'doctor'), ['doctor'])
        self.assertEqual(launcher.command_args('--config "D:\\my config.json" list --results x.json'),
                         ['--config', 'D:\\my config.json', 'list', '--results', 'x.json'])

    def test_unknown_program_and_unclosed_quote_are_rejected(self):
        for line in ['powershell Get-Content config.json', 'python other.py',
                     'python -c something', 'list --results "unclosed']:
            with self.assertRaises(ValueError):
                launcher.command_args(line)

    def test_menu_two_uses_selected_result_file(self):
        with patch('builtins.input', return_value=str(self.path)), patch.object(launcher, 'run_agent') as run:
            self.assertTrue(launcher.menu_action('2'))
        run.assert_called_once_with(['list', '--results', str(self.path.resolve())])

    def test_menu_three_validates_index_and_does_not_default_to_zero(self):
        with patch('builtins.input', side_effect=[str(self.path), '99', '-1', '1']), patch.object(launcher, 'run_agent') as run:
            self.assertTrue(launcher.menu_action('3'))
        run.assert_called_once_with(['review', '--results', str(self.path.resolve()),
                                    '--candidate', '1', '--mode', 'handoff'])

    def test_menu_four_uses_selected_file_and_candidate_in_api_mode(self):
        with patch('builtins.input', side_effect=['"' + str(self.path) + '"', '1']), patch.object(launcher, 'run_agent') as run:
            self.assertTrue(launcher.menu_action('4'))
        run.assert_called_once_with(['review', '--results', str(self.path.resolve()),
                                    '--candidate', '1', '--mode', 'api'])

    def test_directory_with_two_results_asks_for_file(self):
        overflow = self.folder / 'overflow_results.json'
        overflow.write_text(json.dumps(self.data), encoding='utf-8')
        with patch('builtins.input', side_effect=[str(self.folder), '1']), patch.object(launcher, 'run_agent') as run:
            launcher.menu_action('2')
        run.assert_called_once_with(['list', '--results', str(overflow.resolve())])

    def test_cancel_does_not_run_any_analysis(self):
        for answers in [[''], [str(self.path), '']]:
            with patch('builtins.input', side_effect=answers), patch.object(launcher, 'run_agent') as run:
                self.assertFalse(launcher.menu_action('4'))
            run.assert_not_called()

    def test_empty_and_wrong_results_do_not_start_review(self):
        self.path.write_text('{"closures": []}', encoding='utf-8')
        with patch('builtins.input', return_value=str(self.path)), patch.object(launcher, 'run_agent') as run:
            self.assertFalse(launcher.menu_action('3'))
            run.assert_not_called()
        self.path.write_text('[]', encoding='utf-8')
        with patch('builtins.input', return_value=str(self.path)), patch.object(launcher, 'run_agent') as run:
            with self.assertRaises(ValueError):
                launcher.menu_action('4')
            run.assert_not_called()

    def test_dyn_prompt_builds_command(self):
        with patch('builtins.input', side_effect=[str(self.folder), '', 'y']), \
                patch.object(launcher, 'run_agent') as run:
            self.assertTrue(launcher.dyn_prompt())
        run.assert_called_once_with(['dyn', str(self.folder), '--dry-run'])

    def test_prompt_accepts_commands_and_recovers_from_missing_results(self):
        (self.root / 'config.json').write_text('{}', encoding='utf-8')
        with patch.object(launcher, 'ROOT', self.root), patch.object(launcher.os, 'chdir'), \
             patch('builtins.input', side_effect=['help', 'list', 'list --results selected.json', '0']), \
             patch.object(launcher, 'run_agent') as run:
            launcher.main()
        run.assert_called_once_with(['list', '--results', 'selected.json'])

    def test_run_agent_passes_argv_without_a_shell(self):
        args = ['list', '--results', r'D:\a b\semi;colon&file.json']
        with patch.object(launcher.subprocess, 'run') as run:
            launcher.run_agent(args)
        argv = run.call_args.args[0]
        self.assertEqual(argv[3], str(launcher.ROOT / 'agent.py'))
        self.assertEqual(argv[4:], args)
        self.assertFalse(run.call_args.kwargs.get('shell', False))

    def test_module_local_number_one_dispatches_by_selected_module(self):
        with patch('builtins.input', side_effect=['1', '0']), \
             patch.object(launcher, 'menu_action') as action:
            launcher.module_menu('1')
        action.assert_called_once_with('2')

        with patch('builtins.input', side_effect=['1', '0']), \
             patch.object(launcher, 'menu_action') as action:
            launcher.module_menu('2')
        action.assert_called_once_with('7')

    def test_batch_prompt_selects_three_stage_method_and_accepts_custom_limits(self):
        answers = [r'D:\firmware\httpd', 'general', 'known CVEs', '246', '12000']
        with patch('builtins.input', side_effect=answers), patch.object(launcher, 'run_agent') as run:
            self.assertTrue(launcher.batch_prompt())
        args = run.call_args.args[0]
        self.assertEqual(args[0:3], ['batch', r'D:\firmware\httpd', '--focus'])
        self.assertIn('--method', args)
        self.assertEqual(args[args.index('--method') + 1], 'study')
        self.assertEqual(args[args.index('--max-candidates') + 1], '246')
        self.assertEqual(args[args.index('--total-tools') + 1], '12000')


if __name__ == '__main__':
    unittest.main()

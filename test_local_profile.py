"""Tests for the satellite/offline local-model profile (P1/P2)."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import agent
import toolsearch_cli
from agent_layer import gate

PLUGIN_PATH = Path(__file__).parent / 'plugins' / 'toolsearch' / 'plugin.py'
_spec = importlib.util.spec_from_file_location('toolsearch_plugin_local_profile', PLUGIN_PATH)
plugin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plugin)


class TestLocalModelSettings(unittest.TestCase):
    def test_local_loopback_needs_no_key_and_does_not_call_dpapi(self):
        config = {'llm_base_url': 'http://127.0.0.1:18080/v1',
                  'llm_model': 'qwen2.5-7b-instruct',
                  'api_key_env': 'LOCAL_MODEL_KEY'}
        with patch.dict(os.environ, {'LOCAL_MODEL_KEY': ''}), \
                patch.object(agent, 'load_key', side_effect=AssertionError('DPAPI must not be used')):
            base, model, key = agent.model_settings(config)
        self.assertEqual(base, 'http://127.0.0.1:18080/v1')
        self.assertEqual(model, 'qwen2.5-7b-instruct')
        self.assertEqual(key, '')

    def test_local_optional_explicit_env_key(self):
        config = {'llm_base_url': 'http://127.0.0.1:18080/v1', 'llm_model': 'm',
                  'api_key_env': 'LOCAL_MODEL_KEY'}
        with patch.dict(os.environ, {'LOCAL_MODEL_KEY': 'local'}):
            self.assertEqual(agent.model_settings(config)[2], 'local')

    def test_cloud_still_requires_key(self):
        config = {'llm_base_url': 'https://api.deepseek.com', 'llm_model': 'deepseek-chat',
                  'api_key_env': 'DEEPSEEK_API_KEY'}
        with patch.object(agent, 'load_key', return_value=''):
            with self.assertRaises(ValueError):
                agent.model_settings(config)

    def test_offline_mode_rejects_remote_model(self):
        config = {'llm_base_url': 'https://api.deepseek.com', 'llm_model': 'deepseek-chat',
                  'api_key_env': 'DEEPSEEK_API_KEY', 'offline_mode': True}
        with patch.object(agent, 'load_key', return_value='x'):
            with self.assertRaises(ValueError):
                agent.model_settings(config)

    def test_local_model_request_strips_deepseek_options_and_proxy(self):
        reply = {'choices': [{'message': {'content': '{"status":"ok"}'}}]}
        config = {'timeout_seconds': 30, 'llm_options': {
            'temperature': 0, 'max_tokens': 512,
            'thinking': {'type': 'enabled'},
            'response_format': {'type': 'json_object'}}, 'llm_proxy': 'http://127.0.0.1:7897'}
        messages = [{'role': 'user', 'content': 'Return JSON.'}]
        with patch.object(agent, 'model_settings',
                          return_value=('http://127.0.0.1:18080/v1', 'qwen2.5-7b-instruct', '')), \
                patch.object(agent, 'http_json', return_value=reply) as request:
            content = agent.model_request(config, messages)
        self.assertEqual(content, '{"status":"ok"}')
        payload = request.call_args.args[1]
        self.assertNotIn('thinking', payload)
        self.assertNotIn('response_format', payload)
        self.assertEqual(payload['temperature'], 0)
        self.assertEqual(payload['max_tokens'], 512)
        self.assertEqual(request.call_args.kwargs['proxy'], 'direct')
        self.assertIsNone(request.call_args.kwargs['key'])


class TestOfflineGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {'max_rounds': 2, 'max_tool_calls': 4,
                       'max_evidence_chars': 6000, 'offline_mode': True}
        self.run_dir = Path(self.tmp.name) / 'run'

    def test_offline_mode_blocks_online_even_if_state_allows_online(self):
        _, state, runtime = agent.start_tool_discovery(
            'find a tool for firmware rootfs audit', self.config, run_dir=self.run_dir)
        self.assertTrue(state['offline_mode'])
        state['allow_online_tools'] = True  # offline must still win
        online = {'tool': 'plugin.toolsearch.search',
                  'args': {'query': 'firmware unpacking', 'online': True}}
        rejection = gate.check_request(state, online, runtime, self.config)
        self.assertEqual(rejection['reason'], 'online_not_allowed')
        self.assertIn('offline_mode', rejection['detail'])
        fetch = gate.check_request(state, {'tool': 'plugin.toolsearch.fetch',
                                           'args': {'url': 'https://example.org/x'}},
                                   runtime, self.config)
        self.assertEqual(fetch['reason'], 'online_not_allowed')
        offline = gate.check_request(state, {'tool': 'plugin.toolsearch.search',
                                             'args': {'query': 'firmware unpacking',
                                                      'online': False}},
                                     runtime, self.config)
        self.assertIsNone(offline)

    def test_offline_mode_rejects_allow_online_flag(self):
        with self.assertRaises(ValueError):
            agent.start_tool_discovery('find a tool', self.config, run_dir=self.run_dir,
                                       allow_online=True)


class TestOfflineToolsearch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._env = patch.dict(os.environ, {'TOOLSEARCH_CACHE_DIR': self.tmp.name,
                                            'TOOLSEARCH_OFFLINE': '1'})
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_plugin_offline_never_calls_network(self):
        with patch.object(plugin, '_http_json', side_effect=AssertionError('network used')):
            result = plugin._search({'query': 'firmware static analysis',
                                     'capability': 'static_analysis', 'online': True,
                                     'sources': 'github,web', 'limit': 3})
            fetched = plugin._fetch({'url': 'https://example.org/page'})
            cards = plugin._cards({'candidates': [{'name': 'x',
                                                   'repo': 'https://github.com/x/y'}],
                                   'limit': 1})
        self.assertTrue(result['ok'])
        self.assertEqual(result['online']['stats']['web_requests'], 0)
        self.assertEqual(result['online']['stats']['github_requests'], 0)
        self.assertFalse(fetched['ok'])
        self.assertIn('offline_mode', fetched['error'])
        self.assertEqual(cards['stats']['fetch_requests'], 0)
        self.assertEqual(cards['stats']['index_cards'], 1)
        self.assertEqual(cards['cards'][0]['summary_method'], 'index_only')
        self.assertTrue(cards['cards'][0]['offline'])

    def test_offline_config_file_is_honored_by_plugin(self):
        cfg_path = Path(self.tmp.name) / 'satellite.json'
        cfg_path.write_text(json.dumps({'offline_mode': True}), encoding='utf-8')
        with patch.dict(os.environ, {'TOOLSEARCH_OFFLINE': '', 'TOOLSEARCH_CONFIG': str(cfg_path)}):
            self.assertTrue(plugin._offline_mode())
            result = plugin._search({'query': 'firmware static analysis', 'online': True,
                                     'limit': 2})
        self.assertTrue(result['ok'])
        self.assertEqual(result['online']['stats']['web_requests'], 0)

    def test_cli_rejects_online_in_offline_mode(self):
        base = dict(limit=5, max_queries=1, online=True, sources='github,web', cards=0,
                    local_model=False, offline=True, no_cache=False, config=None,
                    query='firmware static analysis', capability='static_analysis',
                    out=str(Path(self.tmp.name) / 'out'))
        with self.assertRaises(ValueError):
            toolsearch_cli.run(SimpleNamespace(**base))

    def test_cli_offline_cards_use_index_only(self):
        args = SimpleNamespace(limit=5, max_queries=1, online=False, sources='github,web',
                               cards=2, local_model=False, offline=True, no_cache=False,
                               config=None, query='firmware static analysis',
                               capability='static_analysis',
                               out=str(Path(self.tmp.name) / 'out-cards'))
        result = toolsearch_cli.run(args)
        self.assertEqual(len(result['cards']), 2)
        self.assertTrue(all(card['summary_method'] == 'index_only'
                            for card in result['cards']))
        self.assertEqual(result['cards_stats']['fetch_requests'], 0)
        self.assertEqual(result['cards_stats']['index_cards'], 2)
        report = (Path(args.out) / 'tool-discovery.md').read_text(encoding='utf-8')
        self.assertIn('能力卡', report)
        self.assertIn('index_only', report)

    def test_cli_offline_run_uses_index_only(self):
        args = SimpleNamespace(limit=5, max_queries=1, online=False, sources='github,web',
                               cards=1, local_model=False, offline=True, no_cache=False,
                               config=None, query='firmware static analysis',
                               capability='static_analysis',
                               out=str(Path(self.tmp.name) / 'out'))
        result = toolsearch_cli.run(args)
        self.assertTrue(result['offline_mode'])
        self.assertIsNone(result.get('online'))
        self.assertTrue(result['candidates'])
        self.assertEqual(len(result['cards']), 1)
        self.assertTrue((Path(args.out) / 'tool-discovery.json').is_file())
        report = (Path(args.out) / 'tool-discovery.md').read_text(encoding='utf-8')
        self.assertIn('offline', report)


class TestLocalPromptAndFallback(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {'max_rounds': 4, 'max_tool_calls': 8, 'max_evidence_chars': 6000,
                       'local_model': True, 'local_prompt': True, 'offline_mode': True,
                       'local_max_rounds': 3, 'local_max_tool_calls': 5}
        self.run_dir = Path(self.tmp.name) / 'run'

    def test_local_prompt_is_compact_and_budget_capped(self):
        config = dict(self.config)
        agent.apply_objective(config, 'fast')
        self.assertEqual(config['max_rounds'], 3)
        self.assertEqual(config['max_tool_calls'], 5)
        cloud = {'max_rounds': 4, 'max_tool_calls': 12}
        agent.apply_objective(cloud, 'fast')
        self.assertEqual((cloud['max_rounds'], cloud['max_tool_calls']), (4, 12))
        _, state, _ = agent.start_tool_discovery(
            'find firmware rootfs audit tool', config, run_dir=self.run_dir,
            allowlist='plugin.toolsearch.search,plugin.firmware-auditor.scan')
        packet = agent.request_packet(state, config)
        instructions = packet['instructions']
        self.assertIn('Return ONLY one JSON object per turn', instructions)
        self.assertNotIn('Your job: find suitable external tools', instructions)
        self.assertIn('"plugin":', instructions)
        self.assertLess(len(instructions), 3200)
        state['evidence'].append({'id': 'E0001', 'tool': 'plugin.firmware-auditor.scan',
                                  'ok': True, 'args': {'rootfs': 'D:/fixture'},
                                  'result': {'result': {'summary': {'total': 1}}}})
        scan_prompt = agent.request_packet(state, config)['instructions']
        self.assertIn('Call finish NOW', scan_prompt)

    def test_local_json_repair_retries_once(self):
        config = dict(self.config)
        _, state, _ = agent.start_tool_discovery(
            'find firmware rootfs audit tool', config, run_dir=self.run_dir,
            allowlist='plugin.toolsearch.search')
        finish = {'action': 'finish', 'status': 'insufficient_evidence',
                  'summary': 'no target', 'evidence': [], 'missing_evidence': ['rootfs'],
                  'next_steps': [], 'tool_recommendations': []}
        with patch.object(agent, 'model_request',
                          side_effect=['not JSON at all', json.dumps(finish)]) as request:
            decision = agent.model_decision(state, config, self.run_dir)
        self.assertEqual(decision['action'], 'finish')
        self.assertEqual(request.call_count, 2)
        self.assertEqual(len(state['json_repairs']), 1)
        self.assertTrue((self.run_dir / 'model-response-1-repair.json').is_file())
        repair_messages = request.call_args_list[1].args[1]
        self.assertEqual(repair_messages[-2]['content'], 'not JSON at all')

    def test_non_local_does_not_repair(self):
        config = {'max_rounds': 2, 'max_tool_calls': 4, 'max_evidence_chars': 2000,
                  'llm_base_url': 'https://example.invalid/v1'}
        _, state, _ = agent.start_tool_discovery(
            'find a tool', config, run_dir=self.run_dir, allowlist='plugin.toolsearch.search')
        with patch.object(agent, 'model_request', return_value='not JSON') as request:
            with self.assertRaises(ValueError):
                agent.model_decision(state, config, self.run_dir)
        self.assertEqual(request.call_count, 1)

    def test_local_autonomous_finish_missing_findings_is_normalized(self):
        config = dict(self.config)
        _, state, _ = agent.start_tool_discovery(
            'find a tool', config, run_dir=self.run_dir, allowlist='plugin.toolsearch.search')
        state['analysis_kind'] = 'autonomous'
        state['evidence'].append({'id': 'E0001', 'tool': 'decompile', 'ok': True,
                                  'args': {'address': '0x1000'}, 'result': 'x'})
        finish = {'action': 'finish', 'status': 'insufficient_evidence',
                  'summary': 'no target', 'evidence': [], 'missing_evidence': [],
                  'next_steps': []}
        repaired = dict(finish, findings=[])
        with patch.object(agent, 'model_request',
                          side_effect=[json.dumps(finish), json.dumps(repaired)]) as request:
            decision = agent.model_decision(state, config, self.run_dir)
        self.assertEqual(request.call_count, 1)
        self.assertEqual(decision.get('findings'), [])
        self.assertEqual(len(state['finish_normalizations']), 1)
        self.assertEqual(state['finish_normalizations'][0]['field'], 'findings')

    def test_local_autonomous_guidance_lists_successful_calls_and_duplicate_feedback(self):
        config = dict(self.config)
        _, state, _ = agent.start_tool_discovery(
            'analyze a function', config, run_dir=self.run_dir,
            allowlist='plugin.toolsearch.search')
        state['analysis_kind'] = 'autonomous'
        state['evidence'] = [
            {'id': 'E0001', 'tool': 'decompile', 'ok': True, 'args': {'address': '0x1000'}},
            {'id': 'E0002', 'tool': 'xrefs', 'ok': True, 'args': {'address': '0x1000'}},
            {'id': 'E0003', 'tool': 'extract_chains', 'ok': True, 'args': {'address': '0x1000'}},
            {'id': 'E0004', 'tool': 'entry_role', 'ok': True, 'args': {'name': 'fn_name'}},
        ]
        state['protocol_feedback'] = [
            {'tool': 'callers', 'args': {'address': '0x1000'}, 'reason': 'duplicate_request'}]
        state['gate_blocked'] = True
        instructions = agent.request_packet(state, config)['instructions']
        self.assertIn('Already successful tool calls', instructions)
        self.assertIn('do NOT repeat', instructions)
        self.assertIn('rejected as duplicate_request', instructions)
        self.assertIn('requirements are already satisfied', instructions)
        self.assertIn('Tool argument reminder', instructions)
        self.assertIn('strings={"query":str}', instructions)
        self.assertIn('evidence pack missing RPC', instructions)

    def test_deterministic_no_model_uses_offline_search_and_scan(self):
        root = Path(self.tmp.name) / 'rootfs'
        (root / 'etc').mkdir(parents=True)
        (root / 'bin').mkdir()
        (root / 'etc' / 'passwd').write_text('root:x:0:0:root:/root:/bin/sh\n', encoding='utf-8')
        task = f'对 {root} 做固件 rootfs 静态安全审计并给出工具推荐'
        _, state, runtime = agent.start_tool_discovery(
            task, self.config, run_dir=self.run_dir,
            allowlist='plugin.toolsearch.search,plugin.firmware-auditor.scan')
        with patch.object(agent, 'model_request', side_effect=AssertionError('model must not be called')):
            agent.run_deterministic_tool_discovery(self.run_dir, state, runtime, self.config)
        self.assertEqual(state['status'], 'completed')
        review = state['review']
        self.assertEqual(review['status'], 'insufficient_evidence')
        self.assertIn('不是漏洞确认', review['summary'])
        self.assertEqual([e['tool'] for e in state['evidence']],
                         ['plugin.toolsearch.search', 'plugin.firmware-auditor.scan'])
        self.assertTrue(any(item.get('used') for item in review['tool_recommendations']))
        self.assertTrue(any(not item.get('used') for item in review['tool_recommendations']))
        self.assertEqual(state['tool_calls'], 2)

    def test_deterministic_without_rootfs_finishes_with_missing_evidence(self):
        _, state, runtime = agent.start_tool_discovery(
            '找适合固件审计的工具并给推荐', self.config, run_dir=self.run_dir,
            allowlist='plugin.toolsearch.search,plugin.firmware-auditor.scan')
        agent.run_deterministic_tool_discovery(self.run_dir, state, runtime, self.config)
        self.assertEqual(state['status'], 'completed')
        self.assertEqual(state['review']['status'], 'insufficient_evidence')
        self.assertTrue(any('rootfs' in item for item in state['review']['missing_evidence']))
        self.assertEqual([e['tool'] for e in state['evidence']], ['plugin.toolsearch.search'])


class TestTeacherOfflineTools(unittest.TestCase):
    """offline_tools decouples offline tools from the local-model endpoint."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {'max_rounds': 2, 'max_tool_calls': 4, 'max_evidence_chars': 2000,
                       'offline_tools': True, 'local_prompt': True}

    def test_cloud_teacher_allowed_with_offline_tools(self):
        config = {'llm_base_url': 'https://api.deepseek.com', 'llm_model': 'deepseek-chat',
                  'api_key_env': 'TEACHER_KEY', 'offline_tools': True, 'local_prompt': True}
        with patch.dict(os.environ, {'TEACHER_KEY': 'x'}):
            base, model, key = agent.model_settings(config)
        self.assertEqual((base, model, key), ('https://api.deepseek.com', 'deepseek-chat', 'x'))

    def test_gate_blocks_online_with_offline_tools_but_not_offline_model(self):
        run_dir = Path(self.tmp.name) / 'run'
        _, state, runtime = agent.start_tool_discovery(
            'find a tool', self.config, run_dir=run_dir)
        self.assertTrue(state['offline_tools'])
        self.assertFalse(state['offline_mode'])
        online = {'tool': 'plugin.toolsearch.search',
                  'args': {'query': 'firmware unpacking', 'online': True}}
        rejection = gate.check_request(state, online, runtime, self.config)
        self.assertEqual(rejection['reason'], 'online_not_allowed')
        self.assertIn('offline_tools', rejection['detail'])
        fetch = gate.check_request(state, {'tool': 'plugin.toolsearch.fetch',
                                           'args': {'url': 'https://example.org/x'}},
                                   runtime, self.config)
        self.assertEqual(fetch['reason'], 'online_not_allowed')
        allowed = gate.check_request(state, {'tool': 'plugin.toolsearch.search',
                                             'args': {'query': 'firmware unpacking',
                                                      'online': False}},
                                     runtime, self.config)
        self.assertIsNone(allowed)
        with self.assertRaises(ValueError):
            agent.start_tool_discovery('find a tool', self.config,
                                       run_dir=Path(self.tmp.name) / 'run2',
                                       allow_online=True)

    def test_plugin_honors_offline_tools_config(self):
        cfg_path = Path(self.tmp.name) / 'teacher.json'
        cfg_path.write_text(json.dumps({'offline_tools': True}), encoding='utf-8')
        with patch.dict(os.environ, {'TOOLSEARCH_CACHE_DIR': self.tmp.name,
                                     'TOOLSEARCH_OFFLINE': '',
                                     'TOOLSEARCH_CONFIG': str(cfg_path)}), \
                patch.object(plugin, '_http_json', side_effect=AssertionError('network used')):
            self.assertTrue(plugin._offline_mode())
            result = plugin._search({'query': 'firmware static analysis',
                                     'online': True, 'sources': 'github,web', 'limit': 2})
        self.assertEqual(result['online']['stats']['web_requests'], 0)
        self.assertEqual(result['online']['stats']['github_requests'], 0)


if __name__ == '__main__':
    unittest.main()

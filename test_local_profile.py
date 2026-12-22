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
        self.assertEqual(cards['cards'][0]['summary_method'], 'fetch_error')

    def test_offline_config_file_is_honored_by_plugin(self):
        cfg_path = Path(self.tmp.name) / 'satellite.json'
        cfg_path.write_text(json.dumps({'offline_mode': True}), encoding='utf-8')
        with patch.dict(os.environ, {'TOOLSEARCH_OFFLINE': '', 'TOOLSEARCH_CONFIG': str(cfg_path)}):
            self.assertTrue(plugin._offline_mode())
            result = plugin._search({'query': 'firmware static analysis', 'online': True,
                                     'limit': 2})
        self.assertTrue(result['ok'])
        self.assertEqual(result['online']['stats']['web_requests'], 0)

    def test_cli_rejects_online_and_cards_in_offline_mode(self):
        base = dict(limit=5, max_queries=1, online=True, sources='github,web', cards=0,
                    local_model=False, offline=True, no_cache=False, config=None,
                    query='firmware static analysis', capability='static_analysis',
                    out=str(Path(self.tmp.name) / 'out'))
        with self.assertRaises(ValueError):
            toolsearch_cli.run(SimpleNamespace(**base))
        bad_cards = dict(base, online=False, cards=2)
        with self.assertRaises(ValueError):
            toolsearch_cli.run(SimpleNamespace(**bad_cards))

    def test_cli_offline_run_uses_index_only(self):
        args = SimpleNamespace(limit=5, max_queries=1, online=False, sources='github,web',
                               cards=0, local_model=False, offline=True, no_cache=False,
                               config=None, query='firmware static analysis',
                               capability='static_analysis',
                               out=str(Path(self.tmp.name) / 'out'))
        result = toolsearch_cli.run(args)
        self.assertTrue(result['offline_mode'])
        self.assertIsNone(result.get('online'))
        self.assertTrue(result['candidates'])
        self.assertTrue((Path(args.out) / 'tool-discovery.json').is_file())
        report = (Path(args.out) / 'tool-discovery.md').read_text(encoding='utf-8')
        self.assertIn('offline', report)


if __name__ == '__main__':
    unittest.main()

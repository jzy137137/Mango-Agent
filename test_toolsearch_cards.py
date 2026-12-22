"""Tests for capability cards (fetch + rule summary / optional local model)."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PLUGIN_PATH = Path(__file__).parent / 'plugins' / 'toolsearch' / 'plugin.py'
_spec = importlib.util.spec_from_file_location('toolsearch_plugin_cards', PLUGIN_PATH)
plugin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plugin)

import toolsearch_cli
from plugin_system import PluginRegistry

PAGE = {
    'title': 'OFRAK: unpack, modify and repack binaries',
    'content': (
        '# OFRAK\n\n'
        'OFRAK is a binary analysis and modification platform that can unpack, extract, '
        'modify and repack firmware images and binaries.\n\n'
        '## License\nMIT License\n'),
    'truncated': False,
    'content_chars': 220,
}
CANDIDATE = {'name': 'redballoonsecurity/ofrak',
             'repo': 'https://github.com/redballoonsecurity/ofrak'}


class TestToolsearchCards(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._env = patch.dict(os.environ, {'TOOLSEARCH_CACHE_DIR': self.tmp.name})
        self._env.start()
        self.addCleanup(self._env.stop)
        for key in ('TOOLSEARCH_DISABLE_ONLINE', 'TOOLSEARCH_NO_CACHE',
                    'TOOLSEARCH_LOCAL_MODEL_URL', 'TOOLSEARCH_LOCAL_MODEL'):
            os.environ.pop(key, None)

    def test_manifest_registers_cards_tool(self):
        registry = PluginRegistry()
        self.assertEqual(registry.errors, [])
        self.assertIn('plugin.toolsearch.cards', registry.tools)

    def test_rule_card_and_cost(self):
        with patch.object(plugin, '_http_json', return_value=PAGE) as http, \
                patch.object(plugin, '_api_key', return_value='test-key'):
            result = plugin._cards({'candidates': [CANDIDATE], 'limit': 1})
        self.assertTrue(result['ok'])
        self.assertEqual(result['count'], 1)
        card = result['cards'][0]
        self.assertEqual(card['summary_method'], 'rule')
        self.assertIn('unpack', card['summary'].lower())
        self.assertIn('firmware_unpack', card['capabilities'])
        self.assertEqual(card['license_guess'], 'MIT')
        self.assertTrue(card['hint_only'])
        self.assertEqual(card['trust'], 'untrusted_external')
        self.assertEqual(result['stats']['fetch_requests'], 1)
        self.assertAlmostEqual(result['stats']['estimated_cost_cny'], 0.005)
        self.assertEqual(http.call_count, 1)
        self.assertTrue(http.call_args[0][0].endswith('/v1/tools/fetch'))

    def test_cache_avoids_second_fetch(self):
        with patch.object(plugin, '_http_json', return_value=PAGE) as http, \
                patch.object(plugin, '_api_key', return_value='test-key'):
            first = plugin._cards({'candidates': [CANDIDATE], 'limit': 1})
            second = plugin._cards({'candidates': [CANDIDATE], 'limit': 1})
        self.assertEqual(http.call_count, 1)
        self.assertEqual(first['stats']['fetch_requests'], 1)
        self.assertEqual(second['stats']['fetch_requests'], 0)
        self.assertEqual(second['stats']['fetch_cache_hits'], 1)
        self.assertGreaterEqual(second['stats']['card_cache_hits'], 1)
        self.assertEqual(second['stats']['estimated_cost_cny'], 0.0)

    def test_local_model_optional_and_fallback(self):
        model_reply = {'choices': [{'message': {'content': json.dumps({
            'summary': 'OFRAK 是一个二进制解包与修改平台。',
            'capabilities': ['firmware_unpack', 'binary_repack'],
            'license': 'MIT',
            'caveats': ['需人工确认'], }, ensure_ascii=False)}}]}
        calls = []

        def fake_http(url, payload, **kwargs):
            calls.append((url, payload))
            if url.endswith('/v1/tools/fetch'):
                return PAGE
            if url.endswith('/v1/chat/completions'):
                return model_reply
            raise AssertionError('unexpected url ' + url)

        with patch.dict(os.environ, {'TOOLSEARCH_LOCAL_MODEL_URL': 'http://127.0.0.1:11434/v1',
                                     'TOOLSEARCH_LOCAL_MODEL': 'qwen-test'}), \
                patch.object(plugin, '_http_json', side_effect=fake_http), \
                patch.object(plugin, '_api_key', return_value='test-key'):
            result = plugin._cards({'candidates': [CANDIDATE], 'limit': 1,
                                    'use_local_model': True})
        card = result['cards'][0]
        self.assertEqual(card['summary_method'], 'local_model')
        self.assertEqual(card['local_model'], 'qwen-test')
        self.assertIn('解包', card['summary'])
        self.assertEqual(result['stats']['local_model_calls'], 1)
        chat_calls = [(u, p) for u, p in calls if u.endswith('/v1/chat/completions')]
        self.assertEqual(len(chat_calls), 1)
        self.assertEqual(chat_calls[0][1]['model'], 'qwen-test')

        # The same candidate is enriched again without local model configured:
        # use a fresh cache so the local-model card is not reused.
        with tempfile.TemporaryDirectory() as tmp2, \
                patch.dict(os.environ, {'TOOLSEARCH_CACHE_DIR': tmp2}), \
                patch.object(plugin, '_http_json', return_value=PAGE), \
                patch.object(plugin, '_api_key', return_value='test-key'):
            fallback = plugin._cards({'candidates': [CANDIDATE], 'limit': 1,
                                      'use_local_model': True})
        card = fallback['cards'][0]
        self.assertEqual(card['summary_method'], 'rule')
        self.assertIn('local_model_error', card)
        self.assertEqual(fallback['stats']['local_model_errors'], 1)
        self.assertEqual(card['local_model_error'].startswith('local model not configured'), True)

    def test_report_renders_capability_cards(self):
        with patch.object(plugin, '_http_json', return_value=PAGE), \
                patch.object(plugin, '_api_key', return_value='test-key'):
            result = plugin._cards({'candidates': [CANDIDATE], 'limit': 1})
        report = toolsearch_cli.render_markdown({
            'query': 'firmware unpacking', 'index_size': 17, 'candidates': [],
            'online': None, 'cards': result['cards'], 'cards_stats': result['stats'],
        })
        self.assertIn('能力卡（1 张）', report)
        self.assertIn('OFRAK', report)
        self.assertIn('能力标签', report)
        self.assertIn('许可证猜测：MIT', report)
        self.assertIn('fetch 请求 1 次', report)

    def test_cli_validation_for_cards(self):
        class Args:
            limit = 5
            max_queries = 1
            online = False
            cards = 6
            local_model = False
        with self.assertRaises(ValueError):
            toolsearch_cli._validate_args(Args())

        class Args2:
            limit = 5
            max_queries = 1
            online = False
            cards = 0
            local_model = True
        with self.assertRaises(ValueError):
            toolsearch_cli._validate_args(Args2())


if __name__ == '__main__':
    unittest.main()

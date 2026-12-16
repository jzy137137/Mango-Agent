"""Tests for the read-only external tool discovery plugin."""
import json
import os
import unittest
from unittest.mock import patch
from pathlib import Path

import agent
from plugin_system import PluginRegistry


class TestToolSearch(unittest.TestCase):
    def setUp(self):
        self.registry = PluginRegistry()

    def test_manifest_registers_discovery_tools(self):
        self.assertTrue(self.registry.errors == [])
        self.assertIn('plugin.toolsearch.search', self.registry.tools)
        self.assertIn('plugin.toolsearch.list', self.registry.tools)
        self.assertIn('plugin.toolsearch.describe', self.registry.tools)

    def test_offline_search_ranks_fwmap_for_firmware_chains(self):
        result = self.registry.execute(
            'plugin.toolsearch.search',
            {'query': 'firmware source sink analysis'})['result']
        self.assertTrue(result['ok'])
        self.assertTrue(result['recommendation_only'])
        self.assertFalse(result['install_allowed'])
        self.assertTrue(result['hint_only'])
        self.assertEqual(result['source'], 'curated_index')
        self.assertNotIn('online', result)
        ids = [item['id'] for item in result['candidates']]
        self.assertIn('fwmap', ids)
        self.assertEqual(ids[0], 'fwmap')
        for card in result['candidates']:
            self.assertTrue(card['recommendation_only'])
            self.assertFalse(card['install_allowed'])
            self.assertNotIn('install_command', card)
            self.assertNotIn('download_url', card)
            self.assertTrue(card.get('why_recommended'))

    def test_capability_search_finds_decompiler(self):
        result = self.registry.execute(
            'plugin.toolsearch.search',
            {'query': 'binary analysis', 'capability': 'decompile'})['result']
        ids = [item['id'] for item in result['candidates']]
        self.assertIn('ghidra', ids)
        self.assertIn('radare2', ids)

    def test_describe_returns_capability_card(self):
        result = self.registry.execute(
            'plugin.toolsearch.describe', {'tool_id': 'ghidra'})['result']
        self.assertTrue(result['ok'])
        self.assertEqual(result['card']['id'], 'ghidra')
        self.assertIn('caveats', result['card'])
        self.assertEqual(result['card']['safety'], 'local_read_only_static')
        self.assertFalse(result['install_allowed'])

    def test_list_filters_by_capability(self):
        result = self.registry.execute(
            'plugin.toolsearch.list', {'capability': 'firmware_unpack'})['result']
        ids = [item['id'] for item in result['tools']]
        self.assertIn('binwalk', ids)
        self.assertIn('unblob', ids)
        self.assertNotIn('ghidra', ids)

    def test_unknown_tool_is_structured_failure(self):
        with self.assertRaises(RuntimeError):
            self.registry.execute('plugin.toolsearch.describe',
                                  {'tool_id': 'not-a-real-tool'})

    def test_unknown_argument_is_rejected(self):
        with self.assertRaises(ValueError):
            self.registry.execute('plugin.toolsearch.search',
                                  {'query': 'x', 'install': True})

    def test_online_failure_keeps_offline_results(self):
        with patch.dict(os.environ, {'TOOLSEARCH_DISABLE_ONLINE': '1'}):
            result = self.registry.execute(
                'plugin.toolsearch.search',
                {'query': 'firmware source sink', 'online': True, 'limit': 3})['result']
        self.assertTrue(result['ok'])
        self.assertIn('github=error', result['summary'])
        self.assertIn('error', result['online'])
        self.assertTrue(result['candidates'])

    def test_agent_discovery_prompt_offers_tool_search(self):
        state = {
            'evidence': [], 'round': 0, 'tool_calls': 0,
            'binary_sha256': 'synthetic', 'status': 'pending_model',
            'analysis_kind': 'autonomous', 'discovery_mode': True,
            'plugin_descriptions': self.registry.describe(),
        }
        config = {'max_evidence_chars': 1000, 'max_rounds': 6,
                  'max_tool_calls': 16, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertIn('plugin.toolsearch.search', packet['instructions'])
        self.assertIn('recommendation-only', packet['instructions'])
        self.assertIn('untrusted external metadata', packet['instructions'])
        self.assertIn('explicit human approval', packet['instructions'])

    def test_curated_index_is_well_formed(self):
        data = json.loads((Path(__file__).parent / 'plugins' / 'toolsearch' / 'index.json')
                          .read_text(encoding='utf-8'))
        tools = data['tools']
        ids = [item['id'] for item in tools]
        self.assertEqual(len(ids), len(set(ids)))
        for item in tools:
            for field in ('id', 'name', 'repo', 'description', 'capabilities',
                          'safety', 'local_status'):
                self.assertTrue(item.get(field), f'{item.get("id")} missing {field}')
            self.assertNotIn('install_command', item)
            self.assertNotIn('download_url', item)
            self.assertIsInstance(item['capabilities'], list)


if __name__ == '__main__':
    unittest.main()

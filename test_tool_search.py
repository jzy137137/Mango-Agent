"""Tests for the read-only external tool discovery plugin."""
import unittest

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


if __name__ == '__main__':
    unittest.main()

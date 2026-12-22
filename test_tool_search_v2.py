"""Tests for multi-source online tool discovery (toolsearch v2)."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PLUGIN_PATH = Path(__file__).parent / 'plugins' / 'toolsearch' / 'plugin.py'
_spec = importlib.util.spec_from_file_location('toolsearch_plugin_v2', PLUGIN_PATH)
plugin = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plugin)

import toolsearch_cli


class TestToolSearchV2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.entries = plugin._load_index()
        self._env = patch.dict(os.environ, {'TOOLSEARCH_CACHE_DIR': self.tmp.name})
        self._env.start()
        self.addCleanup(self._env.stop)
        self._saved = {key: os.environ.get(key) for key in
                       ('TOOLSEARCH_DISABLE_ONLINE', 'TOOLSEARCH_NO_CACHE')}
        for key in self._saved:
            os.environ.pop(key, None)

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    # ---- query planning -------------------------------------------------
    def test_plan_uses_short_capability_phrases(self):
        plan = plugin._plan_online_queries(
            'firmware unpacking security analysis', 'firmware_unpack', 1)
        self.assertEqual(plan['github'], ['firmware unpacking'])
        self.assertEqual(len(plan['web']), 1)
        self.assertIn('firmware unpacking', plan['web'][0])
        self.assertIn('github', plan['web'][0])
        self.assertNotIn('_', plan['github'][0])

    def test_plan_respects_max_queries_and_falls_back_to_query(self):
        plan = plugin._plan_online_queries('firmware unpacking', 'firmware_unpack', 2)
        self.assertEqual(plan['github'], ['firmware unpacking', 'firmware extraction'])
        self.assertEqual(len(plan['web']), 2)
        raw = plugin._plan_online_queries('some custom tool query', '', 1)
        self.assertEqual(raw['github'], ['some custom tool query'])
        self.assertIn('some custom tool query', raw['web'][0])

    def test_capability_aliases_and_fuzzy_resolution(self):
        self.assertEqual(plugin._resolve_capability('firmware_unpacking'), 'firmware_unpack')
        self.assertEqual(plugin._resolve_capability('firmware_rootfs_audit'),
                         'firmware_rootfs_audit')
        self.assertEqual(plugin._resolve_capability('firmware_rootfs_static_audit'),
                         'firmware_rootfs_audit')
        self.assertEqual(plugin._resolve_capability('binary_hardening'), 'binary_hardening')
        self.assertIsNone(plugin._resolve_capability('zzz_magic_unknown'))
        plan = plugin._plan_online_queries('固件 rootfs 静态安全审计',
                                           'firmware_rootfs_audit', 1)
        self.assertEqual(plan['github'], ['firmware rootfs audit'])
        self.assertIn('github', plan['web'][0])
        result = plugin._search({'query': '固件 rootfs 静态安全审计',
                                 'capability': 'firmware_rootfs_audit', 'limit': 8})
        self.assertEqual(result['resolved_capability'], 'firmware_rootfs_audit')
        self.assertEqual([card['id'] for card in result['candidates']][0], 'firmware-auditor')

    # ---- online web search ----------------------------------------------
    def test_web_search_normalizes_and_marks_untrusted(self):
        reply = {'results': [
            {'title': 'OFRAK', 'url': 'https://github.com/redballoonsecurity/ofrak',
             'snippet': 'unpack modify repack', 'summary': 'summary text',
             'site_name': 'github.com', 'authority': 3, 'rerank_score': 2.4,
             'date': '2025-01-01T00:00:00+00:00'},
            {'title': 'unblob', 'url': 'https://pypi.org/project/unblob/',
             'snippet': 'extractor', 'summary': 'extractor summary',
             'site_name': 'pypi.org', 'authority': 4, 'rerank_score': 1.9},
        ]}
        with patch.object(plugin, '_http_json', return_value=reply) as http, \
                patch.object(plugin, '_api_key', return_value='test-key'):
            result = plugin._search({
                'query': 'firmware unpacking', 'capability': 'firmware_unpack',
                'online': True, 'sources': 'web', 'limit': 5})
        online = result['online']
        self.assertEqual(online['sources'], ['web'])
        self.assertEqual(online['count'], 2)
        self.assertEqual(http.call_count, 1)
        url, payload = http.call_args[0][0], http.call_args[0][1]
        self.assertTrue(url.endswith('/v1/tools/search'))
        self.assertEqual(payload['count'], 5)
        self.assertFalse(payload['need_content'])
        self.assertEqual(online['stats']['web_requests'], 1)
        self.assertEqual(online['stats']['web_billable_requests'], 1)
        self.assertAlmostEqual(online['stats']['estimated_cost_cny'], 0.005)
        card = online['candidates'][0]
        self.assertEqual(card['source'], 'web_search')
        self.assertEqual(card['trust'], 'untrusted_external')
        self.assertTrue(card['recommendation_only'])
        self.assertFalse(card['install_allowed'])
        self.assertTrue(card['hint_only'])
        self.assertTrue(card['new_candidate'])
        self.assertEqual(card['repo'], 'https://github.com/redballoonsecurity/ofrak')
        self.assertEqual(result['summary'],
                         f"curated_index candidates={len(result['candidates'])} web=2")

    def test_web_result_matching_curated_index_is_known(self):
        reply = {'results': [
            {'title': 'Ghidra', 'url': 'https://github.com/NationalSecurityAgency/ghidra',
             'snippet': 'NSA reverse engineering', 'summary': 'decompiler',
             'authority': 4, 'rerank_score': 2.8},
        ]}
        with patch.object(plugin, '_http_json', return_value=reply), \
                patch.object(plugin, '_api_key', return_value='test-key'):
            result = plugin._search({
                'query': 'binary decompiler', 'capability': 'decompile',
                'online': True, 'sources': 'web', 'limit': 5})
        online = result['online']
        self.assertEqual(len(online['known_in_index']), 1)
        self.assertEqual(online['known_in_index'][0]['index_id'], 'ghidra')
        self.assertEqual(online['new_candidates'], [])

    def test_cache_avoids_second_paid_web_request(self):
        reply = {'results': [
            {'title': 'OFRAK', 'url': 'https://github.com/redballoonsecurity/ofrak',
             'snippet': 'unpack', 'summary': 'unpack', 'authority': 3, 'rerank_score': 2.0},
        ]}
        with patch.object(plugin, '_http_json', return_value=reply) as http, \
                patch.object(plugin, '_api_key', return_value='test-key'):
            first = plugin._search({'query': 'firmware unpacking', 'online': True,
                                    'sources': 'web', 'limit': 5})
            second = plugin._search({'query': 'firmware unpacking', 'online': True,
                                     'sources': 'web', 'limit': 5})
        self.assertEqual(http.call_count, 1)
        self.assertEqual(first['online']['stats']['web_requests'], 1)
        self.assertAlmostEqual(first['online']['stats']['estimated_cost_cny'], 0.005)
        self.assertEqual(second['online']['stats']['web_requests'], 0)
        self.assertEqual(second['online']['stats']['web_cache_hits'], 1)
        self.assertEqual(second['online']['stats']['estimated_cost_cny'], 0.0)
        self.assertEqual(second['online']['count'], 1)

    def test_max_queries_limits_web_calls_and_cost(self):
        fake = [{'id': 'web:x', 'name': 'candidate', 'url': 'https://example.com/tool',
                 'description': 'x', 'source': 'web_search', 'trust': 'untrusted_external',
                 'recommendation_only': True, 'install_allowed': False, 'hint_only': True}]
        with patch.object(plugin, '_web_search', return_value=(fake, True)) as web:
            result = plugin._search({'query': 'firmware unpacking', 'capability': 'firmware_unpack',
                                     'online': True, 'sources': 'web', 'limit': 5,
                                     'max_queries': 2})
        self.assertEqual(web.call_count, 2)
        self.assertEqual(result['online']['stats']['web_requests'], 2)
        self.assertAlmostEqual(result['online']['stats']['estimated_cost_cny'], 0.01)

    # ---- merging and dedupe ---------------------------------------------
    def test_merge_dedupes_and_splits_known_new(self):
        raw = [
            {'name': 'NationalSecurityAgency/ghidra',
             'repo': 'https://github.com/NationalSecurityAgency/ghidra',
             'source': 'github_search', 'stars': 1000, 'matched_query': 'decompiler'},
            {'name': 'redballoonsecurity/ofrak',
             'repo': 'https://github.com/redballoonsecurity/ofrak',
             'source': 'github_search', 'stars': 2090, 'matched_query': 'firmware unpacking'},
            {'name': 'OFRAK', 'url': 'https://github.com/redballoonsecurity/ofrak/',
             'source': 'web_search', 'authority': 3, 'rerank_score': 2.0,
             'matched_query': 'firmware unpacking tool github'},
            {'name': 'some blog', 'url': 'https://example.org/firmware-tools',
             'source': 'web_search', 'authority': 2, 'rerank_score': 1.5,
             'matched_query': 'firmware unpacking tool github'},
        ]
        merged = plugin._annotate_online(raw, self.entries)
        self.assertEqual(len(merged), 3)
        by_key = {plugin._repo_key(item.get('repo') or item.get('url')): item for item in merged}
        ghidra = by_key['github:nationalsecurityagency/ghidra']
        self.assertTrue(ghidra['known_in_index'])
        self.assertEqual(ghidra['index_id'], 'ghidra')
        ofrak = by_key['github:redballoonsecurity/ofrak']
        self.assertFalse(ofrak['known_in_index'])
        self.assertTrue(ofrak['new_candidate'])
        self.assertEqual(sorted(ofrak['sources']), ['github_search', 'web_search'])
        self.assertEqual(len(ofrak['matched_queries']), 2)
        self.assertIn('rank_score', ofrak)

    def test_merge_marks_package_page_as_known_by_name(self):
        raw = [
            {'name': 'unblob', 'title': 'unblob',
             'url': 'https://pypi.org/project/unblob/',
             'description': 'extract and unpack firmware images',
             'source': 'web_search', 'authority': 4, 'rerank_score': 2.0,
             'matched_query': 'firmware unpacking tool github'},
        ]
        merged = plugin._annotate_online(raw, self.entries, query='firmware unpacking')
        self.assertEqual(len(merged), 1)
        self.assertTrue(merged[0]['known_in_index'])
        self.assertEqual(merged[0]['index_id'], 'unblob')
        self.assertEqual(merged[0]['index_match'], 'name')

    def test_merge_drops_dotfiles_and_noise_and_ranks_relevant_above_adjacent(self):
        raw = [
            {'name': 'zszszszsz/.config',
             'repo': 'https://github.com/zszszszsz/.config',
             'description': 'CONFIG_MODULES=y CONFIG_HAVE_DOT_CONFIG',
             'source': 'github_search', 'stars': 999,
             'matched_query': 'firmware binary diff'},
            {'name': 'HayatoG/iss_pc',
             'repo': 'https://github.com/HayatoG/iss_pc',
             'description': 'Native PC port of a PS4 game; runs your game dump; no game or firmware files included',
             'source': 'github_search', 'stars': 900,
             'matched_query': 'firmware emulation'},
            {'name': 'pr0v3rbs/FirmAE',
             'repo': 'https://github.com/pr0v3rbs/FirmAE',
             'description': 'Large-scale emulation of IoT firmware for dynamic analysis',
             'source': 'github_search', 'stars': 300,
             'matched_query': 'firmware emulation'},
            {'name': 'someone/emulation-notes',
             'repo': 'https://github.com/someone/emulation-notes',
             'description': 'Notes about emulation',
             'source': 'github_search', 'stars': 500,
             'matched_query': 'firmware emulation'},
        ]
        dropped = []
        merged = plugin._annotate_online(raw, self.entries, query='firmware emulation',
                                         dropped=dropped)
        names = [item['name'] for item in merged]
        self.assertNotIn('zszszszsz/.config', names)
        self.assertNotIn('HayatoG/iss_pc', names)
        reasons = {item['name']: item['reason'] for item in dropped}
        self.assertEqual(reasons['zszszszsz/.config'], 'dotfile_or_config_repo')
        self.assertEqual(reasons['HayatoG/iss_pc'], 'non_security_domain')
        by_name = {item['name']: item for item in merged}
        self.assertGreater(by_name['pr0v3rbs/FirmAE']['relevance'],
                           by_name['someone/emulation-notes']['relevance'])
        self.assertGreater(by_name['pr0v3rbs/FirmAE']['rank_score'],
                           by_name['someone/emulation-notes']['rank_score'])

    def test_noise_filter_keeps_security_switch_tool_and_drops_game_port(self):
        raw = [
            {'name': 'AmberELEC/AmberELEC',
             'repo': 'https://github.com/AmberELEC/AmberELEC',
             'description': 'Handheld firmware optimized for Anbernic devices',
             'topics': ['emulation', 'retroarch'],
             'source': 'github_search', 'matched_query': 'firmware emulation'},
            {'name': 'retro-esp32/RetroESP32',
             'repo': 'https://github.com/retro-esp32/RetroESP32',
             'description': 'Odroid Go Launcher, Emulator and ROM Manager',
             'source': 'github_search', 'matched_query': 'firmware emulation'},
            {'name': 'TomOstt/SwitchBlade',
             'repo': 'https://github.com/TomOstt/SwitchBlade',
             'description': 'Reverse engineering platform for Nintendo Switch firmware analysis',
             'source': 'github_search', 'matched_query': 'firmware emulation'},
        ]
        dropped = []
        merged = plugin._annotate_online(raw, self.entries, query='firmware emulation',
                                         dropped=dropped)
        self.assertEqual([item['name'] for item in merged], ['TomOstt/SwitchBlade'])
        self.assertEqual({item['reason'] for item in dropped}, {'non_security_domain'})

    def test_web_noise_pages_and_duplicate_names_are_filtered(self):
        raw = [
            {'name': 'Build software better, together',
             'title': 'Build software better, together',
             'url': 'https://github.com/topics/binary-diff#1',
             'description': 'Here are 18 public repositories matching this topic',
             'source': 'web_search', 'matched_query': 'firmware binary diff'},
            {'name': 'Add files via upload',
             'title': 'Add files via upload',
             'url': 'https://github.com/mtlabs-dev/fw_region_diff/commit/a650bcb#1',
             'description': 'Firmware region diff commit page',
             'source': 'web_search', 'matched_query': 'firmware binary diff'},
            {'name': 'Rust Crates', 'title': 'Rust Crates',
             'url': 'https://crates.xuanwu.openatom.cn/crate/hereticus?version=0.4.0#1',
             'description': 'hereticus: compare functions between two binaries',
             'source': 'web_search', 'matched_query': 'firmware binary diff'},
            {'name': 'hereticus', 'title': 'hereticus',
             'url': 'https://crates.xuanwu.openatom.cn/crate/hereticus-image?version=0.4.0#1',
             'description': 'hereticus-image: parse ELF, Mach-O and PE files',
             'source': 'web_search', 'matched_query': 'firmware binary diff'},
            {'name': 'hereticus', 'title': 'hereticus',
             'url': 'https://crates.xuanwu.openatom.cn/crate/hereticus-unpack?version=0.7.0#1',
             'description': 'hereticus-unpack: unpack firmware containers',
             'source': 'web_search', 'matched_query': 'firmware binary diff'},
            {'name': 'wc0x2b/hereticus', 'title': 'GitHub - wc0x2b/hereticus: Compare two versions',
             'url': 'https://github.com/wc0x2b/hereticus#1',
             'description': 'Compare two versions of a binary or firmware',
             'source': 'web_search', 'matched_query': 'firmware binary diff'},
        ]
        dropped = []
        merged = plugin._annotate_online(raw, self.entries, query='firmware binary diff',
                                         dropped=dropped)
        names = [item['name'] for item in merged]
        self.assertEqual(names, ['wc0x2b/hereticus'])
        self.assertTrue(any('crates' in url or 'hereticus-' in url
                            for url in merged[0].get('related_urls', [])))
        reasons = [item['reason'] for item in dropped]
        self.assertEqual(reasons.count('generic_aggregator_page'), 1)
        self.assertIn('github_listing_page', reasons)
        self.assertIn('github_non_tool_page', reasons)

    def test_semantic_device_emulator_filter_and_proxy_duplicate_merge(self):
        raw = [
            {'name': 'mikroverk/esp32sim', 'repo': 'https://github.com/mikroverk/esp32sim',
             'description': 'Open-source ESP32 emulator. Run real firmware locally or in your browser - no hardware',
             'source': 'github_search', 'stars': 1400, 'matched_query': 'firmware emulation'},
            {'name': 'm5agent/m5stack-esp-emulator',
             'repo': 'https://github.com/m5agent/m5stack-esp-emulator',
             'description': 'Multi-device M5Stack UIFlow2 virtual-host simulator',
             'source': 'github_search', 'stars': 500, 'matched_query': 'firmware emulation'},
            {'name': 'boardemul - BoardEmul', 'url': 'https://pypi.org/project/boardemul/',
             'description': 'Run and test your ESP32-S3 firmware without the board.',
             'source': 'web_search', 'matched_query': 'firmware emulation'},
            {'name': 'pr0v3rbs/FirmAE', 'repo': 'https://github.com/pr0v3rbs/FirmAE',
             'description': 'Towards Large-Scale Emulation of IoT Firmware for Dynamic Analysis',
             'source': 'github_search', 'stars': 987, 'matched_query': 'firmware emulation'},
            {'name': 'microsoft/binskim', 'repo': 'https://github.com/microsoft/binskim',
             'description': 'A binary static analysis tool that checks ELF, PE and Mach-O binaries',
             'source': 'github_search', 'stars': 868, 'matched_query': 'binary static analysis tool'},
            {'name': 'github.com/microsoft/binskim | proxy.golang.org',
             'url': 'https://proxy.golang.org/github.com/microsoft/binskim/@v/list',
             'description': 'proxy page for binskim', 'source': 'web_search',
             'matched_query': 'binary static analysis tool'},
        ]
        dropped = []
        merged = plugin._annotate_online(raw, self.entries, query='firmware emulation',
                                         dropped=dropped)
        names = [item['name'] for item in merged]
        self.assertIn('pr0v3rbs/FirmAE', names)
        self.assertIn('microsoft/binskim', names)
        self.assertNotIn('mikroverk/esp32sim', names)
        self.assertNotIn('m5agent/m5stack-esp-emulator', names)
        self.assertEqual(sum(1 for item in merged if 'binskim' in item['name']), 1)
        binskim = next(item for item in merged if item['name'] == 'microsoft/binskim')
        self.assertEqual(sorted(binskim['sources']), ['github_search', 'web_search'])
        reasons = [item['reason'] for item in dropped]
        self.assertEqual(reasons.count('developer_board_emulator'), 3)

    # ---- cost/safety switches --------------------------------------------
    def test_disable_online_reports_all_sources_error(self):
        with patch.dict(os.environ, {'TOOLSEARCH_DISABLE_ONLINE': '1'}):
            result = plugin._search({'query': 'firmware source sink', 'online': True, 'limit': 3})
        self.assertTrue(result['ok'])
        self.assertIn('github=error', result['summary'])
        self.assertIn('web=error', result['summary'])
        self.assertIn('error', result['online'])
        self.assertEqual(result['online']['candidates'], [])
        self.assertTrue(result['candidates'])

    def test_online_is_off_by_default(self):
        with patch.object(plugin, '_http_json') as http:
            result = plugin._search({'query': 'firmware source sink analysis'})
        self.assertNotIn('online', result)
        self.assertEqual(http.call_count, 0)
        self.assertEqual(result['source'], 'curated_index')

    def test_sources_alone_does_not_trigger_paid_search(self):
        with patch.object(plugin, '_http_json') as http:
            result = plugin._search({'query': 'firmware unpacking', 'sources': 'web'})
        self.assertNotIn('online', result)
        self.assertEqual(http.call_count, 0)

    # ---- fetch ------------------------------------------------------------
    def test_fetch_is_untrusted_truncated_and_validates_url(self):
        long_text = 'x' * 5000
        with patch.object(plugin, '_http_json', return_value={'title': 'Page', 'content': long_text}), \
                patch.object(plugin, '_api_key', return_value='test-key'):
            result = plugin._fetch({'url': 'https://github.com/redballoonsecurity/ofrak'})
        self.assertTrue(result['ok'])
        self.assertFalse(result['install_allowed'])
        self.assertTrue(result['hint_only'])
        self.assertEqual(result['trust'], 'untrusted_external')
        self.assertEqual(len(result['page']['content']), 4000)
        self.assertTrue(result['page']['truncated'])
        with patch.object(plugin, '_http_json') as http:
            bad = plugin._fetch({'url': 'http://127.0.0.1/admin'})
        self.assertFalse(bad['ok'])
        self.assertEqual(http.call_count, 0)
        self.assertIn('public web URL', bad['error'])

    # ---- CLI/report -------------------------------------------------------
    def test_markdown_report_contains_new_candidates_and_cost(self):
        reply = {'results': [
            {'title': 'OFRAK', 'url': 'https://github.com/redballoonsecurity/ofrak',
             'snippet': 'unpack', 'summary': 'unpack modify repack', 'authority': 3,
             'rerank_score': 2.0},
        ]}
        with patch.object(plugin, '_http_json', return_value=reply), \
                patch.object(plugin, '_api_key', return_value='test-key'):
            result = plugin._search({'query': 'firmware unpacking',
                                     'capability': 'firmware_unpack',
                                     'online': True, 'sources': 'web', 'limit': 5})
        report = toolsearch_cli.render_markdown(result)
        self.assertIn('# 外部工具检索报告', report)
        self.assertIn('新候选', report)
        self.assertIn('OFRAK', report)
        self.assertIn('estimated_cost', report.replace('预估费用', 'estimated_cost'))
        self.assertIn('recommendation_only=true', report)

    def test_cli_rejects_unknown_source(self):
        class Args:
            limit = 5
            max_queries = 1
            online = True
            sources = 'github,unknown'
        with self.assertRaises(ValueError):
            toolsearch_cli._validate_args(Args())


if __name__ == '__main__':
    unittest.main()

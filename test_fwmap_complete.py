"""Unit checks for the one-call fwmap static complete workflow."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PLUGIN_PATH = Path(__file__).parent / 'plugins' / 'fwmap' / 'plugin.py'
SPEC = importlib.util.spec_from_file_location('fwmap_plugin_complete_test', PLUGIN_PATH)
FW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FW)


class TestFwmapComplete(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.binary = self.root / 'httpd'
        self.binary.write_bytes(b'\x7fELF')
        self.rootfs = self.root / 'rootfs'
        self.rootfs.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _detail(self, name, count_key, count_value):
        return {'ok': True, 'tool': name, 'summary': f'{name} ok',
                'result': {count_key: count_value, 'shown': 1, 'endpoints': [] if name != 'm3' else None},
                'content_mode': 'detail', 'evidence_class': 'tool_reported',
                'environment': {'static': 'passed', 'dynamic': 'not_available'},
                'limits': [], 'artifacts': {}, 'hint_only': True, 'provenance': 'fwmap'}

    def test_complete_aggregates_components(self):
        def fake_ghidra(args, tool):
            if tool == 'm2':
                return self._detail('m2', 'total_endpoints', 33)
            if tool == 'm3':
                return self._detail('m3', 'total_candidates', 80)
            return self._detail('auth', 'total_endpoints', 33)

        with patch.object(FW, '_routes', return_value={'ok': True, 'route_count': 121}) as routes, \
                patch.object(FW, '_ghidra_tool', side_effect=fake_ghidra):
            result = FW._complete({'binary': str(self.binary), 'rootfs': str(self.rootfs)})
        routes.assert_called_once()
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['content_mode'], 'complete')
        self.assertEqual(result['evidence_class'], 'tool_reported')
        self.assertTrue(result['hint_only'])
        self.assertEqual(result['counts'], {'routes': 121, 'endpoints': 33,
                                            'candidates': 80, 'auth_total': 33})
        self.assertEqual(result['environment'], {'static': 'passed', 'dynamic': 'not_run'})
        self.assertIn('dynamic=not_run', result['summary'])
        self.assertIn('result', result)

    def test_missing_rootfs_skips_routes(self):
        def fake_ghidra(args, tool):
            return self._detail(tool, 'total_endpoints' if tool != 'm3' else 'total_candidates', 1)
        with patch.object(FW, '_ghidra_tool', side_effect=fake_ghidra):
            result = FW._complete({'binary': str(self.binary)})
        self.assertEqual(result['status'], 'completed')
        self.assertIsNone(result['result']['routes'])
        self.assertIn('rootfs not provided; routes were not run', result['limits'])

    def test_partial_and_total_failure(self):
        def partial_ghidra(args, tool):
            if tool == 'm2':
                return {'ok': False, 'summary': 'm2 failed'}
            return self._detail(tool, 'total_endpoints' if tool != 'm3' else 'total_candidates', 2)
        with patch.object(FW, '_ghidra_tool', side_effect=partial_ghidra):
            result = FW._complete({'binary': str(self.binary)})
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['environment']['static'], 'partial')
        self.assertTrue(result['errors'])

        with patch.object(FW, '_ghidra_tool', return_value={'ok': False, 'summary': 'failed'}):
            failed = FW._complete({'binary': str(self.binary)})
        self.assertFalse(failed['ok'])
        self.assertEqual(failed['summary'], 'fwmap complete static failed: no component succeeded')

    def test_missing_binary_fails_cleanly(self):
        result = FW._complete({'binary': str(self.root / 'missing')})
        self.assertFalse(result['ok'])
        self.assertIn('binary not found', result['summary'])


if __name__ == '__main__':
    unittest.main()

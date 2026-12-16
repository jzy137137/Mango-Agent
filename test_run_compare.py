"""Tests for Agent run comparison summaries."""
import json
import tempfile
import unittest
from pathlib import Path

from agent_layer import run_compare


class TestRunCompare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, state):
        path = self.root / name
        path.mkdir()
        (path / 'state.json').write_text(json.dumps(state), encoding='utf-8')
        return path

    def test_compare_counts_tools_classes_and_findings(self):
        detail = self._write('detail', {
            'status': 'completed', 'round': 5, 'tool_calls': 3,
            'metrics': {'elapsed_seconds': 10.5},
            'evidence': [
                {'tool': 'extract_chains', 'ok': True, 'evidence_class': 'local_evidence'},
                {'tool': 'plugin.fwmap.m2', 'ok': True, 'evidence_class': 'tool_reported'},
                {'tool': 'plugin.fwmap.m2', 'ok': True},
            ],
            'review': {'status': 'insufficient_evidence',
                       'summary': 'detail summary',
                       'findings': [{'status': 'insufficient_evidence'}]},
        })
        complete = self._write('complete', {
            'status': 'completed', 'round': 2, 'tool_calls': 1,
            'metrics': {'elapsed_seconds': 25.0},
            'evidence': [{'tool': 'plugin.fwmap.run', 'ok': True,
                          'evidence_class': 'tool_reported'}],
            'review': {'status': 'insufficient_evidence', 'summary': 'complete summary',
                       'findings': []},
        })
        result = run_compare.compare_runs([('detail', detail), ('complete', complete)])
        detail_row, complete_row = result['runs']
        self.assertEqual(detail_row['evidence_classes'],
                         {'local_evidence': 1, 'tool_reported': 2})
        self.assertEqual(detail_row['tool_counts']['plugin.fwmap.m2'], 2)
        self.assertEqual(detail_row['findings'], 1)
        self.assertEqual(complete_row['plugin_tools'], ['plugin.fwmap.run'])
        self.assertEqual(complete_row['delta_vs_first']['rounds'], -3)
        self.assertEqual(complete_row['delta_vs_first']['tool_calls'], -2)
        self.assertEqual(complete_row['delta_vs_first']['elapsed_seconds'], 14.5)

    def test_missing_state_file_is_reported(self):
        with self.assertRaises(FileNotFoundError):
            run_compare.summarize_run(self.root / 'does-not-exist')


if __name__ == '__main__':
    unittest.main()

"""Tests for truth-labeled study benchmark summarization."""
import json
import tempfile
import unittest
from pathlib import Path

from tools import summarize_truth_benchmark as summarizer


class TestTruthBenchmarkSummary(unittest.TestCase):
    def test_counts_truth_keep_and_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            run = out / 'runs' / 'C0001-a0'
            run.mkdir(parents=True)
            (run / 'keep.json').write_text(json.dumps({
                'decision': 'keep', 'keep_count': 2, 'review_count': 0,
                'demoted_count': 0, 'unresolved_count': 0}), encoding='utf-8')
            (out / 'summary.json').write_text(json.dumps({
                'binary': 'x', 'max_tools': 24, 'depth': 2, 'model': False,
                'entries': [{'id': 'C0001', 'address': '0x1000', 'name': 'handler',
                             'record': 'completed', 'attempt': 1,
                             'upper_bound': {'supported': 2}}]}), encoding='utf-8')
            truth = out / 'truth.json'
            truth.write_text(json.dumps({'cases': [
                {'address': '0x1000', 'name': 'handler', 'truth': 'handler',
                 'label': 'cmdi', 'cves': ['CVE-1']}]}), encoding='utf-8')
            result = summarizer.summarize(out, truth)
        self.assertEqual(result['entries'], 1)
        self.assertEqual(result['decisions'], {'keep': 1})
        self.assertEqual(result['truth_keep'], 1)
        self.assertEqual(result['truth_entries'], 1)
        self.assertEqual(result['rows'][0]['cves'], ['CVE-1'])
        self.assertEqual(result['rows'][0]['upper_bound'], {'supported': 2})


if __name__ == '__main__':
    unittest.main()

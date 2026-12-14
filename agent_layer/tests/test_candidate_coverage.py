"""Synthetic checks for candidate coverage against a truth set."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_layer import analysis_tools, candidate_coverage


class TestCoverage(unittest.TestCase):
    def test_coverage_reports_hits_and_missing(self):
        truth = {'functions': {'formWriteFacMac': ['CVE-1'], 'TendaTelnet': ['CVE-2']}}
        candidates = [{'address': '0x1', 'name': 'formWriteFacMac'},
                      {'address': '0x2', 'name': 'other'}]
        result = candidate_coverage.coverage(truth, candidates)
        self.assertEqual(result['truth_count'], 2)
        self.assertEqual(result['hit_count'], 1)
        self.assertEqual(result['hits'], ['formwritefacmac'])
        self.assertEqual(result['missing'], ['tendatelnet'])

    def test_collect_pages_until_exhausted(self):
        pages = [
            {'candidates': [{'address': '0x1', 'name': 'a'}], 'next_offset': 1},
            {'candidates': [{'address': '0x2', 'name': 'b'}], 'next_offset': None},
        ]
        with patch.object(analysis_tools, 'execute', side_effect=pages) as execute:
            rows = candidate_coverage.collect(object(), 'cmdi', page_size=1)
        self.assertEqual([row['name'] for row in rows], ['a', 'b'])
        self.assertEqual(execute.call_count, 2)
        self.assertEqual(execute.call_args_list[0].args[2],
                         {'focus': 'cmdi', 'offset': 0, 'count': 1})
        self.assertEqual(execute.call_args_list[1].args[2],
                         {'focus': 'cmdi', 'offset': 1, 'count': 1})

    def test_run_merges_focus_pages(self):
        pages = {
            'cmdi': [{'address': '0x1', 'name': 'formWriteFacMac'}],
            'overflow': [{'address': '0x1', 'name': 'formWriteFacMac'},
                         {'address': '0x2', 'name': 'TendaTelnet'}],
        }

        def fake_collect(ida, focus, page_size):
            return pages[focus]

        with tempfile.TemporaryDirectory() as folder:
            truth = Path(folder) / 'truth.json'
            truth.write_text(json.dumps({'functions': {
                'formWriteFacMac': [], 'TendaTelnet': []}}), encoding='utf-8')
            with patch.object(candidate_coverage, 'collect', side_effect=fake_collect):
                result = candidate_coverage.run(object(), truth)
        self.assertEqual(result['queue_count'], 2)
        self.assertEqual(result['hit_count'], 2)
        self.assertEqual(result['missing'], [])


if __name__ == '__main__':
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path

from tools import run_blind_ranked as rr


class BlindRankedSelectionTest(unittest.TestCase):
    def test_filter_role_and_sink_count_order(self):
        data = {'candidates': [
            {'name': 'a', 'address': '0x300', 'role': 'handler', 'sinks': ['sprintf']},
            {'name': 'b', 'address': '0x100', 'role': 'handler', 'sinks': ['sprintf', 'strcpy']},
            {'name': 'c', 'address': '0x200', 'role': 'handler_callee', 'sinks': ['sprintf']},
            {'name': 'd', 'address': '0x400', 'role': 'handler', 'sinks': ['sprintf', 'strcpy', 'sscanf']},
            {'name': 'e', 'address': '0x500', 'role': 'unreachable', 'sinks': []},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'roles.json'
            p.write_text(json.dumps(data), encoding='utf-8')
            by_addr = rr.select_candidates(str(p), 'handler')
            self.assertEqual([c['name'] for c in by_addr], ['b', 'a', 'd'])
            by_sink = rr.select_candidates(str(p), 'handler', order='sink_count')
            self.assertEqual([c['name'] for c in by_sink], ['d', 'b', 'a'])
            limited = rr.select_candidates(str(p), 'handler', limit=2, offset=1)
            self.assertEqual([c['name'] for c in limited], ['a', 'd'])

    def test_summarize_truth_and_precision(self):
        runs = [
            {'address': '0x1', 'truth': True, 'truth_name': 't1', 'truth_supported': True,
             'non_truth_supported': False, 'negative_hit': False, 'negative': False,
             'status': 'completed', 'rounds': 2, 'tool_calls': 5, 'model_requests': 2,
             'total_tokens': 100, 'seconds_wall': 10,
             'supported_titles': [{'address': '0x1', 'title': 'x'}], 'cves': ['CVE-1']},
            {'address': '0x2', 'truth': True, 'truth_name': 't2', 'truth_supported': False,
             'non_truth_supported': False, 'negative_hit': False, 'negative': False,
             'status': 'budget_exhausted', 'rounds': 4, 'tool_calls': 10, 'model_requests': 3,
             'total_tokens': 200, 'seconds_wall': 20, 'supported_titles': [], 'cves': []},
            {'address': '0x3', 'truth': False, 'truth_name': None, 'truth_supported': False,
             'non_truth_supported': True, 'negative_hit': False, 'negative': False,
             'status': 'completed', 'rounds': 1, 'tool_calls': 2, 'model_requests': 1,
             'total_tokens': 50, 'seconds_wall': 5, 'supported_titles': [], 'cves': []},
            {'address': '0x4', 'truth': False, 'truth_name': None, 'truth_supported': False,
             'non_truth_supported': True, 'negative_hit': True, 'negative': True,
             'status': 'completed', 'rounds': 1, 'tool_calls': 2, 'model_requests': 1,
             'total_tokens': 50, 'seconds_wall': 5, 'supported_titles': [], 'cves': []},
        ]
        s = rr.summarize(runs, selected_n=4, truth_in_selected=2, negatives_in_selected=1,
                         cve_to_func={'CVE-1': ['t1']})
        self.assertEqual(s['truth_supported'], 1)
        self.assertEqual(s['truth_in_processed'], 2)
        self.assertEqual(s['recall_over_selected_truth'], 0.5)
        self.assertEqual(s['non_truth_supported'], 2)
        self.assertEqual(s['precision_relative_nvd'], round(1 / 3, 4))
        self.assertEqual(s['negative_hits'], 1)
        self.assertEqual(s['negative_fpr'], 1.0)
        self.assertEqual(s['total_model_requests'], 7)


if __name__ == '__main__':
    unittest.main()

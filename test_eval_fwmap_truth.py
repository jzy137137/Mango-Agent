"""Tests for aligning fwmap triage findings with truth cases."""
import unittest

from tools import eval_fwmap_truth


class TestEvalFwmapTruth(unittest.TestCase):
    def test_matches_by_address_and_name_and_records_misses(self):
        truth = {'cases': [
            {'name': 'formA', 'address': '0x1000', 'truth': 'formA', 'label': 'overflow'},
            {'name': 'formB', 'address': '0x2000', 'truth': 'formB', 'label': 'overflow'},
            {'name': 'formC', 'address': '0x3000', 'truth': 'formC', 'label': 'overflow'},
        ]}
        report = {'binaries': [{'chain_list': [
            {'function': 'formA', 'address': '00001000', 'sink': 'strcpy',
             'sink_category': 'bof', 'verdict': 'keep'},
            {'function': 'formB', 'address': '00002000', 'sink': 'sscanf',
             'sink_category': 'bof', 'verdict': 'demoted'},
        ]}], 'agent_rows': []}
        result = eval_fwmap_truth.evaluate(truth, report)
        self.assertEqual(result['kept'], 1)
        self.assertEqual(result['any_chain'], 2)
        self.assertEqual(result['confirmed'], 0)
        self.assertEqual(result['kept_chains'], 1)
        self.assertEqual(result['unique_kept_functions'], 1)
        self.assertEqual(result['kept_function_cve_ratio'], 1.0)
        self.assertEqual([row['name'] for row in result['misses']], ['formB', 'formC'])
        reasons = {row['name']: row['reason'] for row in result['misses']}
        self.assertEqual(reasons['formB'], 'demoted_only')
        self.assertEqual(reasons['formC'], 'no_chain')

    def test_plugin_result_shape_is_supported(self):
        truth = {'cases': [{'name': 'formA', 'address': '0x1000'}]}
        plugin = {'result': {'findings': [
            {'function': 'formA', 'address': '0x1000', 'sink': 'strcpy',
             'verdict': 'keep', 'llm_verdict': 'CONFIRMED'}],
            'agent_rows': []}}
        result = eval_fwmap_truth.evaluate(truth, plugin)
        self.assertEqual(result['kept'], 1)
        self.assertEqual(result['confirmed'], 1)
        self.assertEqual(result['kept_chains'], 1)
        self.assertEqual(result['unique_kept_functions'], 1)


if __name__ == '__main__':
    unittest.main()

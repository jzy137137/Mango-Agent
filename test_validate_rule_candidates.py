"""Tests for rule-only AC15 confirmation context restoration."""
import unittest

from tools import validate_rule_candidates as validator


class TestValidateRuleCandidates(unittest.TestCase):
    def test_legacy_context_restores_old_confirmation_filters(self):
        context = validator.build_keep_context('handler', 'formA', '0x1000', 'legacy')
        self.assertTrue(context['handler_only'])
        self.assertTrue(context['readonly_filter'])
        self.assertTrue(context['candidate_allowed'])
        self.assertEqual(len(context['endpoints']), 1)
        callee = validator.build_keep_context('handler_callee', 'sub_1000', '0x1000', 'legacy')
        self.assertEqual(callee['endpoints'], [])
        mapped_callee = validator.build_keep_context(
            'handler_callee', 'sub_1000', '0x1000', 'legacy',
            {'strategy': 'data-table', 'via': 'sub_guard'})
        self.assertEqual(len(mapped_callee['endpoints']), 1)
        strcmp_callee = validator.build_keep_context(
            'handler_callee', 'sub_1000', '0x1000', 'legacy',
            {'strategy': 'strcmp-chain', 'via': 'sub_guard'})
        self.assertEqual(len(strcmp_callee['endpoints']), 1)
        registration_callee = validator.build_keep_context(
            'handler_callee', 'sub_1000', '0x1000', 'legacy',
            {'strategy': 'registration', 'via': 'formHandler'})
        self.assertEqual(registration_callee['endpoints'], [])
        wide = validator.build_keep_context('handler', 'formA', '0x1000', 'wide')
        self.assertNotIn('handler_only', wide)
        self.assertNotIn('readonly_filter', wide)

    def test_legacy_confirmation_filters_external_wrapper_fprintf(self):
        chains = [{'sink': {'api': 'fprintf'},
                   'source': {'kind': 'external_input_candidate'}}]
        built = {'decision': 'keep', 'representative_chain': 0,
                 'representative': {'sink': 'fprintf'},
                 'features': {'source_provenance': 'external_wrapper'},
                 'keep_count': 1}
        result = validator.apply_legacy_confirmation(built, chains)
        self.assertEqual(result['decision'], 'filtered')
        self.assertEqual(result['filter_reason'], 'external-wrapper-fprintf')

    def test_legacy_confirmation_keeps_sprintf_after_judge(self):
        chains = [{'sink': {'api': 'sprintf'},
                   'source': {'kind': 'external_input_candidate'}}]
        built = {'decision': 'keep', 'representative_chain': 0,
                 'representative': {'sink': 'sprintf'},
                 'features': {'source_provenance': 'external_wrapper'},
                 'keep_count': 1}
        result = validator.apply_legacy_confirmation(built, chains)
        self.assertEqual(result['decision'], 'keep')

    def test_truth_and_negative_summary(self):
        rows = [
            {'function': 'formA', 'address': '0x1000', 'decision': 'keep'},
            {'function': 'formB', 'address': '0x2000', 'decision': 'demoted'},
            {'function': 'negA', 'address': '0x3000', 'decision': 'filtered'},
        ]
        truth = [{'name': 'formA', 'address': '0x1000'},
                 {'name': 'formB', 'address': '0x2000'},
                 {'name': 'formC', 'address': '0x4000'}]
        negatives = [{'name': 'negA', 'address': '0x3000', 'label': 'negative'},
                     {'name': 'formA', 'address': '0x1000', 'label': 'positive'}]
        summary = validator.summarize_truth(rows, truth, negatives)
        self.assertEqual(summary['truth']['keep'], 1)
        self.assertEqual(summary['truth']['recall'], 0.3333)
        self.assertEqual(sorted(item['name'] for item in summary['truth']['misses']),
                         ['formB', 'formC'])
        self.assertEqual(summary['negatives']['total'], 1)
        self.assertEqual(summary['negatives']['keep'], 0)


if __name__ == '__main__':
    unittest.main()

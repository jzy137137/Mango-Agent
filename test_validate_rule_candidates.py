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


if __name__ == '__main__':
    unittest.main()

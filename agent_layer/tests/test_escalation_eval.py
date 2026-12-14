"""Synthetic tests for the escalation combiner."""
import unittest

from agent_layer import escalation_eval


class TestEscalationEval(unittest.TestCase):
    def test_combine_only_fills_unsupported_cases(self):
        first = {'results': [
            {'case': 'a', 'truth': 'a', 'review_status': 'supported'},
            {'case': 'b', 'truth': 'b', 'review_status': 'insufficient_evidence'},
        ]}
        second = {'results': [
            {'case': 'a', 'truth': 'a', 'review_status': 'supported'},
            {'case': 'b', 'truth': 'b', 'review_status': 'supported'},
        ]}
        combined = escalation_eval.combine(first, second)
        self.assertEqual(combined[0]['review_status'], 'supported')
        self.assertFalse(combined[0]['escalated'])
        self.assertEqual(combined[1]['review_status'], 'supported')
        self.assertTrue(combined[1]['escalated'])

    def test_combine_keeps_unsupported_when_escalation_fails(self):
        first = {'results': [{'case': 'a', 'truth': 'a',
                              'review_status': 'insufficient_evidence'}]}
        second = {'results': [{'case': 'a', 'truth': 'a',
                               'review_status': 'insufficient_evidence'}]}
        combined = escalation_eval.combine(first, second)
        self.assertEqual(combined[0]['review_status'], 'insufficient_evidence')
        self.assertFalse(combined[0]['escalated'])


if __name__ == '__main__':
    unittest.main()

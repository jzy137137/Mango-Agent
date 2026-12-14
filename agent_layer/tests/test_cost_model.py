"""Synthetic tests for the bounded cost model."""
import unittest

from agent_layer import cost_model


class TestCostModel(unittest.TestCase):
    def test_estimate_known_and_unknown(self):
        self.assertEqual(cost_model.estimate('fast')['coverage'], 0.55)
        with self.assertRaises(ValueError):
            cost_model.estimate('unknown')

    def test_budget_selects_a_feasible_strategy(self):
        chosen = cost_model.choose_strategy('accurate', time_budget=12)
        self.assertTrue(chosen['feasible'])
        self.assertLessEqual(chosen['seconds'], 12)
        self.assertEqual(chosen['objective'], 'balanced')

    def test_mango_is_only_selected_when_enabled(self):
        without = cost_model.choose_strategy('accurate', time_budget=2000, allow_mango=False)
        with_mango = cost_model.choose_strategy('accurate', time_budget=2000, allow_mango=True)
        self.assertFalse(without['requires_mango'])
        self.assertTrue(with_mango['requires_mango'])

    def test_infeasible_budget_falls_back_to_quick(self):
        chosen = cost_model.choose_strategy('accurate', time_budget=1)
        self.assertFalse(chosen['feasible'])
        self.assertEqual(chosen['objective'], 'fast')

    def test_adjust_objective_downgrades_to_fit(self):
        objective, chosen = cost_model.adjust_objective('accurate', time_budget=12)
        self.assertEqual(objective, 'balanced')
        self.assertLessEqual(chosen['seconds'], 12)

    def test_fit_uses_observed_runs(self):
        results = [
            {'objective': 'fast', 'label': 'cmdi', 'review_status': 'supported',
             'seconds': 10, 'tool_calls': 6},
            {'objective': 'fast', 'label': 'cmdi', 'review_status': 'insufficient_evidence',
             'seconds': 12, 'tool_calls': 8},
        ]
        fitted = cost_model.fit(results)
        self.assertEqual(fitted['fast']['seconds'], 11.0)
        self.assertEqual(fitted['fast']['tool_calls'], 7.0)
        self.assertEqual(fitted['fast']['coverage'], 0.5)


if __name__ == '__main__':
    unittest.main()

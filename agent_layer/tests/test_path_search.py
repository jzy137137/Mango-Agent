"""Tests for the bounded exhaustive path planner."""
import unittest

from agent_layer import path_search


class TestPathSearch(unittest.TestCase):
    def test_plan_policy_is_accurate_only(self):
        self.assertTrue(path_search.should_use_plan('accurate'))
        self.assertFalse(path_search.should_use_plan('balanced'))
        self.assertFalse(path_search.should_use_plan('fast'))

    def test_fast_plan_uses_required_evidence_actions(self):
        plan = path_search.search('fast', seeded=True)
        self.assertTrue(plan['feasible'])
        self.assertIn('extract_chains', plan['actions'])
        self.assertIn('entry_role', plan['actions'])
        self.assertNotIn('mango_full', plan['actions'])
        self.assertLess(plan['seconds'], 10)

    def test_unseeded_plan_includes_candidate_queue(self):
        plan = path_search.search('balanced', seeded=False)
        self.assertTrue(plan['feasible'])
        self.assertIn('candidate_queue', plan['actions'])

    def test_budget_can_exclude_mango(self):
        plan = path_search.search('accurate', time_budget=20, allow_mango=True, seeded=True)
        self.assertTrue(plan['feasible'])
        self.assertFalse(any(name.startswith('mango') for name in plan['actions']))

    def test_infeasible_budget_returns_empty_plan(self):
        plan = path_search.search('accurate', time_budget=0.1, seeded=True)
        self.assertFalse(plan['feasible'])
        self.assertEqual(plan['actions'], [])


if __name__ == '__main__':
    unittest.main()

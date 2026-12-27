"""Synthetic checks for the router protocol evaluation."""
import unittest

from agent_layer import evaluation


class TestEvaluation(unittest.TestCase):
    def setUp(self):
        self.result = evaluation.run()

    def test_all_fixed_scenarios_route_correctly(self):
        metrics = self.result['metrics']
        self.assertEqual(metrics['scenarios'], 8)
        self.assertEqual(metrics['route_correct'], 8)
        self.assertEqual(metrics['route_accuracy'], 1.0)
        self.assertEqual(metrics['focus_correct'], 8)
        self.assertEqual(metrics['executable'], 6)
        self.assertEqual(metrics['clarification_required'], 2)
        self.assertEqual(metrics['local_execute_violations'], 0)
        self.assertEqual(metrics['baseline_tool_count'], 26)

    def test_ambiguous_scenario_is_not_executable(self):
        row = next(item for item in self.result['scenarios'] if item['id'] == 'ambiguous')
        self.assertIsNone(row['workflow'])
        self.assertFalse(row['executable'])
        self.assertTrue(row['clarified'])

    def test_model_draft_row_records_source(self):
        row = next(item for item in self.result['scenarios'] if item['id'] == 'draft-resolves')
        self.assertEqual(row['source'], 'model_draft')
        self.assertTrue(row['executable'])

    def test_review_row_narrows_the_baseline_surface(self):
        row = next(item for item in self.result['scenarios'] if item['id'] == 'review-results')
        self.assertEqual(row['baseline_tools'], 26)
        self.assertEqual(row['routed_tools'], 16)
        self.assertEqual(row['tool_reduction'], 10)
        self.assertEqual(row['baseline_tool_calls'], 16)

    def test_markdown_contains_table_and_metrics(self):
        text = evaluation.render_markdown(self.result)
        self.assertIn('# Agent router evaluation', text)
        self.assertIn('| review-results |', text)
        self.assertIn('route correct: 8/8', text)
        self.assertIn('local_execute violations: 0', text)


if __name__ == '__main__':
    unittest.main()

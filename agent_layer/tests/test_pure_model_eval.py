"""Synthetic tests for the pure-model baseline."""
import unittest

from agent_layer import pure_model_eval


class TestPureModelEval(unittest.TestCase):
    def test_parse_json_and_summary(self):
        self.assertEqual(pure_model_eval.parse_reply('{"status":"supported"}'),
                         {'status': 'supported'})
        results = [
            {'label': 'cmdi', 'status': 'supported', 'seconds': 4},
            {'label': 'cmdi', 'status': 'insufficient_evidence', 'seconds': 6},
            {'label': 'negative', 'status': 'contradicted', 'seconds': 2},
        ]
        summary = pure_model_eval.summarize(results)
        self.assertEqual(summary['cmdi']['supported'], 1)
        self.assertEqual(summary['cmdi']['insufficient'], 1)
        self.assertEqual(summary['cmdi']['avg_seconds'], 5.0)
        self.assertEqual(summary['negative']['contradicted'], 1)


if __name__ == '__main__':
    unittest.main()

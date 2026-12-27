import unittest

from mango.dynamic import path_priority


class TestPathPriority(unittest.TestCase):
    def test_score_uses_statement_distance_and_guard(self):
        s = path_priority.score_chain({
            "source": {"index": 10}, "sink": {"index": 20},
            "propagation": [{}, {}], "guard": ""})
        self.assertEqual(s["distance_proxy"], 10)
        self.assertEqual(s["score"], round(1 / 11, 4))
        g = path_priority.score_chain({
            "source": {"index": 10}, "sink": {"index": 20},
            "propagation": [], "guard": "a && b || c"})
        self.assertEqual(g["guard_conditions"], 2)
        self.assertLess(g["score"], s["score"])

    def test_missing_index_uses_propagation_fallback(self):
        s = path_priority.score_chain({"source": {}, "sink": {},
                                       "propagation": [{}, {}, {}]})
        self.assertEqual(s["distance_proxy"], 3)
        self.assertEqual(s["method"], "propagation-distance-proxy")

    def test_rank_chain_indices(self):
        report = {"flow": {"chains": [
            {"source": {"index": 0}, "sink": {"index": 10}},
            {"source": {"index": 0}, "sink": {"index": 2}},
        ]}}
        self.assertEqual(path_priority.rank_chain_indices(report), [1, 0])


if __name__ == "__main__":
    unittest.main()

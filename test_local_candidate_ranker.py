import unittest

from tools import local_candidate_ranker as lr


class LocalCandidateRankerTest(unittest.TestCase):
    def test_parse_ranking_json_and_fence(self):
        self.assertEqual(lr.parse_ranking('{"top":[3,1,2,1,99]}', 5, 3), [3, 1, 2])
        self.assertEqual(lr.parse_ranking('```json\n{"top":[2,4]}\n```', 5, 4), [2, 4])

    def test_parse_ranking_free_text_fallback(self):
        self.assertEqual(lr.parse_ranking('ranking: 4, 2, 2, 5, 0', 5, 5), [4, 2, 5])

    def test_coverage(self):
        rows = [{'address': hex(i)} for i in range(1, 6)]
        truth = {2, 5}
        self.assertEqual(lr.coverage(rows, truth, [2, 5]), {2: 1, 5: 2})
        self.assertEqual(lr.coverage(rows[::-1], truth, [2, 5]), {2: 1, 5: 2})


if __name__ == '__main__':
    unittest.main()

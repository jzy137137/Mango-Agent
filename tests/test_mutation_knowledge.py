import tempfile
import unittest
from pathlib import Path

from mango.dynamic.repair_knowledge import RepairKnowledge
from mango.dynamic import mutation_knowledge as mk


class TestMutationKnowledge(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.knowledge = RepairKnowledge(Path(self.tmp.name) / "knowledge.json")
        self.sig = mk.mutation_signature(
            {"verdict": "dynamic_no_crash", "sink_category": "bof",
             "sink": "strcpy", "source_api": "websGetVar"})

    def tearDown(self):
        self.tmp.cleanup()

    def test_record_feedback_marks_winning_strategy_and_order(self):
        doc = {"chains": [{
            "failure_signature": self.sig, "positive": True,
            "field_mutations": [{"status": "crash"}], "steps": [{}, {}]}]}
        out = mk.record_feedback(self.knowledge, doc)
        self.assertEqual(out["positive_chains"], 1)
        stats = self.knowledge.lookup(self.sig + "::field_guard")
        self.assertEqual(stats["attempts"], 1)
        self.assertEqual(stats["successes"], 1)
        self.assertEqual(mk.strategy_order(self.sig, self.knowledge)[0],
                         "field_guard")

    def test_no_positive_records_attempts_only(self):
        doc = {"chains": [{
            "failure_signature": self.sig, "positive": False,
            "field_mutations": [{"status": "ok"}], "steps": [{}, {}]}]}
        mk.record_feedback(self.knowledge, doc)
        stats = self.knowledge.lookup(self.sig + "::field_guard")
        self.assertEqual(stats["attempts"], 1)
        self.assertEqual(stats["successes"], 0)
        self.assertEqual(mk.strategy_order(self.sig, self.knowledge),
                         list(mk.DEFAULT_STRATEGIES))

    def test_successful_schema_ranks_before_field(self):
        self.knowledge.record_attempt(self.sig + "::field_guard", "field_guard")
        self.knowledge.record_attempt(self.sig + "::schema", "schema")
        self.knowledge.record_success(self.sig + "::schema", "schema")
        self.assertEqual(mk.strategy_order(self.sig, self.knowledge)[0], "schema")


if __name__ == "__main__":
    unittest.main()

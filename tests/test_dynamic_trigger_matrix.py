"""Tests for the machine-readable dynamic trigger ledger summary."""
import json
import unittest
from pathlib import Path

from mango.dynamic import trigger_matrix


class TestDynamicTriggerMatrix(unittest.TestCase):
    def test_summary_keeps_handler_and_trigger_separate(self):
        ledger = {"entries": [
            {"cve": "CVE-A", "handler_reached": True, "triggered": True,
             "native": True, "harness_assisted": False},
            {"cve": "CVE-B", "handler_reached": True, "triggered": False,
             "native": True, "harness_assisted": False},
            {"cve": "CVE-C", "handler_reached": True, "triggered": True,
             "native": False, "harness_assisted": True},
        ]}
        self.assertEqual(trigger_matrix.validate_ledger(ledger), [])
        summary = trigger_matrix.summarize(ledger)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["handler_reached"], 3)
        self.assertEqual(summary["triggered"], 2)
        self.assertEqual(summary["native_triggered"], 1)
        self.assertEqual(summary["harness_assisted_triggered"], 1)

    def test_invalid_trigger_without_reach_is_rejected(self):
        issues = trigger_matrix.validate_ledger({"entries": [
            {"cve": "CVE-A", "handler_reached": False, "triggered": True},
        ]})
        self.assertTrue(any("triggered without handler_reached" in item for item in issues))

    def test_native_and_harness_assisted_are_mutually_exclusive(self):
        issues = trigger_matrix.validate_ledger({"entries": [
            {"cve": "CVE-A", "handler_reached": True, "triggered": True,
             "native": True, "harness_assisted": True},
        ]})
        self.assertTrue(any("both native and harness_assisted" in item for item in issues))

    def test_dir816l_ledger_matches_documented_counts(self):
        path = (Path(__file__).resolve().parents[1] / "data"
                / "dlink-dir816l-2.06-dynamic-trigger-ledger.json")
        ledger = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(trigger_matrix.validate_ledger(ledger), [])
        summary = trigger_matrix.summarize(ledger)
        self.assertEqual(summary["total"], 8)
        self.assertEqual(summary["handler_reached"], 8)
        self.assertEqual(summary["triggered"], 8)
        self.assertEqual(summary["native_triggered"], 7)
        self.assertEqual(summary["harness_assisted_triggered"], 1)


if __name__ == "__main__":
    unittest.main()

"""Firmware adaptation summary checks."""
import unittest

from mango.rules import adaptation


def chain(kind):
    return {"source": {"api": "sub_X", "kind": kind}, "sink": {"api": "strcpy"}}


class TestAdaptation(unittest.TestCase):
    def test_counts_source_kinds_and_unknown_ratio(self):
        summary = adaptation.summary([chain("external_input_candidate"),
                                      chain("controllability_unverified"),
                                      chain("configuration_unverified")])
        self.assertEqual(summary["source_kinds"],
                         {"external_input_candidate": 1, "controllability_unverified": 1,
                          "configuration_unverified": 1})
        self.assertAlmostEqual(summary["unknown_ratio"], 0.333, places=3)

    def test_high_unknown_ratio_is_called_out(self):
        summary = adaptation.summary([chain("controllability_unverified")] * 4,
                                     entry_available=True)
        self.assertIn("70%", summary["adaptation_note"])
        self.assertIn("复核层", summary["adaptation_note"])

    def test_missing_entry_signal_is_called_out(self):
        summary = adaptation.summary([chain("external_input_candidate")],
                                     entry_available=False)
        self.assertIn("入口过滤已跳过", summary["adaptation_note"])
        self.assertTrue(summary["entry_filter_skipped"] is False)

    def test_empty_chain_list(self):
        summary = adaptation.summary([], entry_available=True)
        self.assertEqual(summary["source_kinds"], {})
        self.assertEqual(summary["unknown_ratio"], 0.0)


if __name__ == "__main__":
    unittest.main()

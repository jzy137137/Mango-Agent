import unittest

import rule_gate


def chain(api, args, via, category="bof", guard=""):
    return {"sink": {"api": api, "arguments": args, "via": via,
                     "argument_index": 1, "sink_category": category},
            "guard": guard, "memory_write": {}}


class TestRuleGate(unittest.TestCase):
    def test_taint_in_destination(self):
        row = chain("strcpy", ["dst", "other"], "dst")
        self.assertEqual(rule_gate.classify(row), ("demoted", "taint-in-destination"))

    def test_normal_copy_is_ambiguous(self):
        row = chain("strcpy", ["dst", "src"], "src")
        self.assertEqual(rule_gate.classify(row)[0], "ambiguous")

    def test_lower_bound_is_not_a_guard(self):
        row = chain("strcpy", ["dst", "src"], "src",
                    guard="if (strlen(src) < 0x38) goto skip;")
        self.assertEqual(rule_gate.classify(row)[0], "ambiguous")

    def test_upper_bound_is_length_checked(self):
        row = chain("strcpy", ["dst", "src"], "src",
                    guard="if (0x38 < strlen(src)) goto skip;")
        self.assertEqual(rule_gate.classify(row), ("demoted", "length-checked"))

    def test_constant_strncpy_is_bounded(self):
        row = chain("strncpy", ["dst", "src", "8"], "src")
        self.assertEqual(rule_gate.classify(row), ("demoted", "bounded-copy"))


if __name__ == "__main__":
    unittest.main()

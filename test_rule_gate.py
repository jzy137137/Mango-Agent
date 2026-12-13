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

    def test_constant_strncpy_with_c_suffix_is_bounded(self):
        row = chain("strncpy", ["dst", "src", "0x200u"], "src")
        self.assertEqual(rule_gate.classify(row), ("demoted", "bounded-copy"))

    def test_induced_format_sink_does_not_read_wrapper_positions(self):
        # sub_7DD20(v8, "bandwidth.mode", 0xA) resolves to fprintf; v8 is the
        # wrapper's first argument but not the inner format string, so the
        # format-position rule must not demote the chain.
        row = {**chain("fprintf", ["v8", "\"bandwidth.mode\"", "0xA"], "v8"),
               "sink": {"api": "fprintf", "arguments": ["v8", "\"bandwidth.mode\"", "0xA"],
                        "via": "v8", "argument_index": 0, "sink_category": "bof",
                        "wrapper": "sub_7DD20"}}
        self.assertNotEqual(rule_gate.classify(row), ("demoted", "taint-not-in-format"))

    def test_induced_sink_with_reaching_parameter_is_not_demoted(self):
        row = {**chain("doSystemCmd", ["v1", "\"x\""], "v1", category="ci"),
               "sink_verified": True}
        self.assertNotEqual(rule_gate.classify(row)[1], "induced-sink-unreachable")

    def test_numeric_narrowed_source_is_demoted(self):
        row = {**chain("doSystemCmd", ["\"echo 0 0 > /etc/conntime%d\"", "v2"], "v2",
                       category="ci"), "numeric_narrowed": True}
        self.assertEqual(rule_gate.classify(row), ("demoted", "numeric-narrowed-source"))

    def test_numeric_narrowing_only_applies_to_numeric_sinks(self):
        row = {**chain("strcpy", ["dst", "src"], "src"), "numeric_narrowed": True}
        self.assertNotEqual(rule_gate.classify(row), ("demoted", "numeric-narrowed-source"))


if __name__ == "__main__":
    unittest.main()

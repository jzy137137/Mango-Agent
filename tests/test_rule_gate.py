import unittest

from mango.rules import rule_gate


def chain(api, args, via, category="bof", guard=""):
    return {"sink": {"api": api, "arguments": args, "via": via,
                     "argument_index": 1, "sink_category": category},
            "guard": guard, "memory_write": {}}


class TestRuleGate(unittest.TestCase):
    def test_taint_in_destination(self):
        row = chain("strcpy", ["dst", "other"], "dst")
        self.assertEqual(rule_gate.classify(row), ("demoted", "taint-in-destination"))

    def test_deep_verified_wrapper_outer_arguments_are_not_inner_positions(self):
        row = chain("strcpy", ["remoteIp", '"255.255.255.255"', "4"], "remoteIp")
        row["sink"].update({"wrapper": "sub_B6C60", "deep_verified": True})
        row["sink_verified"] = True
        self.assertNotEqual(rule_gate.classify(row), ("demoted", "taint-in-destination"))
        self.assertEqual(rule_gate.classify(row)[0], "ambiguous")

    def test_normal_copy_is_ambiguous(self):
        row = chain("strcpy", ["dst", "src"], "src")
        self.assertEqual(rule_gate.classify(row)[0], "ambiguous")

    def test_lower_bound_is_not_a_guard(self):
        row = chain("strcpy", ["dst", "src"], "src",
                    guard="if (strlen(src) < 0x38) goto skip;")
        self.assertEqual(rule_gate.classify(row)[0], "ambiguous")

    def test_upper_bound_is_length_checked(self):
        row = chain("strcpy", ["dst", "src"], "src",
                    guard="if (strlen(src) <= 0x38) {")
        row["memory_write"] = {"capacity": 0x40}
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

    def test_numeric_sprintf_into_tiny_buffer_is_not_safe(self):
        row = chain("sprintf", ["v4", '"%d%d:%d"', "v7 / 10", "v7 % 10", "v6"], "v6")
        row["memory_write"] = {"destination": {"name": "v4", "capacity_bytes": 4}}
        self.assertNotEqual(rule_gate.classify(row), ("demoted", "numeric-format-only"))

    def test_numeric_sprintf_with_room_for_32bit_int_is_demoted(self):
        row = chain("sprintf", ["buf", '"%d"', "x"], "x")
        row["memory_write"] = {"destination": {"name": "buf", "capacity_bytes": 16}}
        self.assertEqual(rule_gate.classify(row), ("demoted", "numeric-format-only"))

    def test_upper_bound_close_to_capacity_is_length_checked(self):
        row = {**chain("strcpy", ["dst", "src"], "src"),
               "guard": "if ( strlen(src) <= 0xFF )", "memory_write": {"capacity": 256}}
        self.assertEqual(rule_gate.classify(row), ("demoted", "length-checked"))

    def test_two_statement_bound_is_length_checked(self):
        row = {**chain("strcpy", ["dst", "src"], "src"),
               "guard": "n = strlen(src)\x00if ( n <= 0x100 )", "memory_write": {"capacity": 256}}
        self.assertEqual(rule_gate.classify(row), ("demoted", "length-checked"))

    def test_small_bound_is_not_protection(self):
        # strlen(src) < 4 only rejects short values, it does not bound the copy.
        row = {**chain("strcpy", ["dst", "src"], "src"),
               "guard": "if ( strlen(src) < 4 )", "memory_write": {"capacity": 256}}
        self.assertNotEqual(rule_gate.classify(row)[1], "length-checked")

    def test_length_check_without_capacity_is_not_used(self):
        row = {**chain("strcpy", ["dst", "src"], "src"),
               "guard": "if ( strlen(src) <= 0xFF )"}
        self.assertNotEqual(rule_gate.classify(row)[1], "length-checked")

    def test_constant_memcpy_within_capacity_is_bounded(self):
        row = {**chain("memcpy", ["dst", "src", "0x40"], "src"),
               "memory_write": {"capacity": 256, "length": "0x40"}}
        self.assertEqual(rule_gate.classify(row), ("demoted", "bounded-copy-fits-capacity"))

    def test_constant_memcpy_exceeding_capacity_is_not_bounded(self):
        row = {**chain("memcpy", ["dst", "src", "0x200"], "src"),
               "memory_write": {"capacity": 256, "length": "0x200"}}
        self.assertNotEqual(rule_gate.classify(row)[1], "bounded-copy-fits-capacity")

    def test_taint_killed_before_sink_is_demoted(self):
        row = {**chain("strcpy", ["dst", "src"], "src"), "taint_killed": True}
        self.assertEqual(rule_gate.classify(row), ("demoted", "taint-killed"))

    def test_unresolved_source_is_demoted(self):
        row = {**chain("strcpy", ["dst", "src"], "src"),
               "source": {"api": "sub_DEAD", "kind": "controllability_unverified"}}
        self.assertEqual(rule_gate.classify(row), ("demoted", "unresolved-source"))

    def test_configuration_source_is_demoted(self):
        row = {**chain("doSystemCmd", ["\"x %s\"", "src"], "src", category="ci"),
               "source": {"api": "nvram_get", "kind": "configuration_unverified"}}
        self.assertEqual(rule_gate.classify(row), ("demoted", "config-source"))

    def test_upstream_bounded_copy_is_demoted(self):
        row = {**chain("strcpy", ["dst", "buf"], "buf"),
               "memory_write": {"capacity": 256}, "bounded_source": 16}
        self.assertEqual(rule_gate.classify(row), ("demoted", "bounded-source"))

    def test_upstream_bound_larger_than_capacity_is_not_bounded(self):
        row = {**chain("strcpy", ["dst", "buf"], "buf"),
               "memory_write": {"capacity": 64}, "bounded_source": 128}
        self.assertNotEqual(rule_gate.classify(row)[1], "bounded-source")


if __name__ == "__main__":
    unittest.main()

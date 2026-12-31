import unittest

from mango.rules import function_keep


def chain(api, args, via):
    return {"source": {"api": "sub_2BA8C", "kind": "external_input_candidate"},
            "sink": {"api": api, "arguments": args, "via": via, "sink_category": "bof"},
            "guard": "", "memory_write": {}}


class TestFunctionKeep(unittest.TestCase):
    def test_ambiguous_command_is_keep(self):
        result = function_keep.build([chain("doSystemCmd", ["%s", "x"], "x")],
                                     [], "f", "0x1")
        self.assertEqual(result["decision"], "keep")
        self.assertEqual(result["representative"]["sink"], "doSystemCmd")
        self.assertEqual(function_keep.dynamic_queue([result])[0]["function"], "f")

    def test_taint_in_destination_is_demoted(self):
        result = function_keep.build([chain("strcpy", ["dst", "other"], "dst")],
                                     [], "f", "0x1")
        self.assertEqual(result["decision"], "demoted")

    def test_format_specifier_does_not_match_a_variable_name(self):
        # The literal "%d" contains the character "d"; it is not the variable
        # referenced by the sink argument, so the chain must be demoted.
        unresolved = {
            "source": {"api": "sub_121CC",
                       "kind": "external_wrapper_unresolved"},
            "sink": {"api": "printf",
                     "arguments": ['"get scan result failed, retry %d\\n"', "v3"],
                     "argument_index": 0, "via": "d", "sink_category": "fmt"},
            "guard": "", "memory_write": {},
        }
        result = function_keep.build([unresolved], [], "sub_2ADAC", "0x2adac")
        self.assertEqual(result["decision"], "demoted")
        self.assertEqual(result["chain_view"]["demoted"][0]["reason"],
                         "via-not-in-sink-args")

    def test_no_chain_is_unresolved(self):
        result = function_keep.build([], [], "f", "0x1")
        self.assertEqual(result["decision"], "unresolved")
        self.assertEqual(function_keep.dynamic_queue([result]), [])

    def test_shortlist_caps_dynamic_queue(self):
        results = [function_keep.build([chain("doSystemCmd", ["%s", "x"], "x")],
                                       [], f"f{i}", hex(i)) for i in range(1, 4)]
        self.assertEqual(len(function_keep.shortlist(results, limit=2)), 2)

    def test_function_features(self):
        result = function_keep.build(
            [chain("doSystemCmd", ["%s", "x"], "x")], [], "f", "0x1",
            {"endpoints": [{"endpoint": "/x"}], "auth": {"evidence": "protected"},
             "entry_xrefs": [{"address": "0x2"}]})
        self.assertTrue(result["features"]["endpoint_mapped"])
        self.assertEqual(result["features"]["auth_status"], "protected")
        self.assertEqual(result["features"]["entry_xrefs"], 1)

    def test_handler_only_filters_non_handler(self):
        result = function_keep.build(
            [chain("doSystemCmd", ["%s", "x"], "x")], [], "sub_x", "0x1",
            {"handler_only": True})
        self.assertEqual(result["decision"], "filtered")

    def test_dynamic_queue_ranks_chain_level_candidates(self):
        command = {"source": {"api": "sub_2BA8C", "kind": "external_wrapper_unresolved",
                              "source_param": "cmdinput"},
                   "sink": {"api": "doSystemCmd", "arguments": ['"echo %s"', "v"],
                            "via": "v", "argument_index": 1, "sink_category": "ci"},
                   "guard": "", "memory_write": {}}
        copy = {"source": {"api": "sub_2BA8C", "kind": "external_wrapper_unresolved",
                           "source_param": None},
                "sink": {"api": "strcpy", "arguments": ["dst", "w"], "via": "w",
                         "argument_index": 1, "sink_category": "bof"},
                "guard": "", "memory_write": {"capacity": 64}}
        result = function_keep.build([copy, command], [], "formX", "0x1000")
        self.assertEqual(result["decision"], "keep")
        queue = function_keep.dynamic_queue([result], [copy, command], limit=2)
        self.assertEqual(len(queue), 2)
        self.assertEqual(queue[0]["sink"], "doSystemCmd")
        self.assertIn("command-sink", queue[0]["reasons"])
        self.assertIn("named-request-parameter", queue[0]["reasons"])
        self.assertEqual(queue[0]["source_param"], "cmdinput")
        self.assertEqual(function_keep.dynamic_queue([result], [copy, command], limit=1)[0]["sink"],
                         "doSystemCmd")

    def test_dynamic_queue_does_not_merge_distinct_destinations(self):
        source = {"api": "get_cgi", "kind": "external_input_candidate",
                  "source_param": None}
        helper = {
            "source": source,
            "sink": {"api": "strcpy", "arguments": ["nvram_wepkey_value", "v"],
                     "via": "v", "argument_index": 1, "sink_category": "bof"},
            "guard": "if (strstr(key, \"wep\"))",
            "memory_write": {"destination": {"name": "nvram_wepkey_value"}},
        }
        stack = {
            "source": source,
            "sink": {"api": "strcpy", "arguments": ["v19", "v16"],
                     "via": "v16", "argument_index": 0, "sink_category": "bof"},
            "guard": "if (strcmp(key, \"dmz_ipaddr\") && strcmp(key, \"hostname\"))",
            "memory_write": {"destination": {
                "name": "v19", "capacity_bytes": 1024, "storage": "stack"}},
        }
        fmt = {
            "source": source,
            "sink": {"api": "sprintf", "arguments": ["g", "\"%s\""],
                     "via": "g", "argument_index": 0, "sink_category": "bof"},
            "guard": "if (x)", "memory_write": {"destination": {"name": "g"}},
        }
        result = {"decision": "keep", "function": "set_basic_api",
                  "address": "0x41b6b0", "chains": [
                      {"chain_index": 0, "decision": "keep"},
                      {"chain_index": 1, "decision": "keep"},
                      {"chain_index": 2, "decision": "keep"},
                  ]}
        queue = function_keep.dynamic_queue([result], [helper, stack, fmt], limit=2)
        self.assertEqual([item["chain_index"] for item in queue], [1, 0])
        self.assertIn("bounded-destination", queue[0]["reasons"])

    def test_chain_view_keeps_every_chain(self):
        kept = chain("doSystemCmd", ["\"%s\"", "x"], "x")
        demoted = chain("strcpy", ["dst", "other"], "dst")
        demoted["missing_evidence"] = ["no-guard-evidence"]
        result = function_keep.build([kept, demoted], [], "f", "0x1")
        self.assertEqual(result["decision"], "keep")
        self.assertEqual(result["kept_chain_indices"], [0])
        self.assertEqual(result["retained_chain_indices"], [0, 1])
        self.assertEqual(len(result["chain_view"]["kept"]), 1)
        self.assertEqual(len(result["chain_view"]["demoted"]), 1)
        self.assertEqual(result["chain_view"]["demoted"][0]["reason"], "taint-in-destination")
        self.assertEqual(result["chain_view"]["demoted"][0]["missing_evidence"],
                         ["no-guard-evidence"])

    def test_confirmation_needs_direct_verified_or_command_chain(self):
        direct = function_keep.build([chain("strcpy", ["dst", "src"], "src")], [], "f", "0x1")
        self.assertTrue(direct["confirmed"])
        command = function_keep.build([chain("doSystemCmd", ["\"%s\"", "src"], "src")],
                                      [], "f", "0x1")
        self.assertTrue(command["confirmed"])
        wrapper = {"source": {"api": "sub_2BA8C", "kind": "external_input_candidate",
                              "source_param": "x"},
                   "sink": {"api": "strcpy", "arguments": ["dst", "src"], "via": "src",
                            "argument_index": 1, "sink_category": "bof", "wrapper": "sub_WRAP"},
                   "sink_verified": False, "guard": "", "memory_write": {}}
        unverified = function_keep.build([wrapper], [], "f", "0x1")
        self.assertEqual(unverified["decision"], "keep")
        self.assertFalse(unverified["confirmed"])
        verified = function_keep.build([dict(wrapper, sink_verified=True)], [], "f", "0x1")
        self.assertTrue(verified["confirmed"])

    def test_unknown_source_goes_to_review_tier(self):
        row = chain("strcpy", ["dst", "src"], "src")
        row["source"] = {"api": "sub_DEAD", "kind": "controllability_unverified"}
        result = function_keep.build([row], [], "f", "0x1")
        self.assertEqual(result["decision"], "review")
        self.assertEqual(result["review_count"], 1)
        self.assertEqual(result["chain_view"]["review"][0]["reason"], "unresolved-source")

    def test_readonly_getter_is_filtered_for_a_normal_sink(self):
        row = chain("strcpy", ["dst", "src"], "src")
        result = function_keep.build([row], [], "formGetThing", "0x1",
                                     {"readonly_filter": True})
        self.assertEqual(result["decision"], "filtered")
        self.assertEqual(result["filter_reason"], "read-only-getter")

    def test_readonly_getter_survives_when_kept_chain_is_out_param_sink(self):
        row = chain("GetValue", ['"adv.ddns1.pwd"', "buf"], "buf")
        row["source"] = {"api": "GetValue", "kind": "external_input_candidate"}
        row["sink"]["out_param_sink"] = True
        row["memory_write"] = {"destination": {"capacity_bytes": 32}}
        result = function_keep.build([row], [], "formGetSysToolDDNS", "0x77c84",
                                     {"readonly_filter": True})
        self.assertEqual(result["decision"], "keep")
        self.assertTrue(result["confirmed"])

    def test_deep_verified_wrapper_confirms_only_for_registered_handler(self):
        row = chain("strcpy", ["dst", "src"], "src")
        row["sink"] = dict(row["sink"], wrapper="sub_FORWARD")
        row["sink_verified"] = True
        row["sink"]["deep_verified"] = True
        handler = function_keep.build([row], [], "formX", "0x1", {"entry_role": "handler"})
        self.assertTrue(handler["confirmed"])
        callee = function_keep.build([row], [], "sub_X", "0x1",
                                     {"entry_role": "handler_callee"})
        self.assertFalse(callee["confirmed"])


if __name__ == "__main__":
    unittest.main()

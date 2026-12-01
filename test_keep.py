import unittest

import function_keep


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


if __name__ == "__main__":
    unittest.main()

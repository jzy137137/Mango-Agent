"""Synthetic object-field / function-table reviewed witness tests."""
import unittest

from mango.analysis import object_dispatch_taint
from mango.rules import keep_rules


class TestObjectDispatchTaint(unittest.TestCase):
    def profile(self):
        return {
            "object_dispatch_chains": [{
                "function": "target_handler",
                "address": "0x1234",
                "source": {"api": "getenv", "kind": "external_direct",
                           "source_param": "HTTP_COOKIE"},
                "sink": {"api": "system", "arguments": ["v25"],
                         "argument_index": 0, "via": "v25"},
                "sink_verified": True,
                "path": [{"kind": "object_field_write", "offset": 4},
                         {"kind": "function_table_dispatch", "index": 26}],
            }],
        }

    def test_witness_matches_by_name_or_address(self):
        profile = self.profile()
        by_name = object_dispatch_taint.chains_for_function(profile, "target_handler", "0x1234")
        by_address = object_dispatch_taint.chains_for_function(profile, "", "0x1234")
        self.assertEqual(len(by_name), 1)
        self.assertEqual(len(by_address), 1)
        self.assertEqual(by_name[0]["chain_engine"], "object_dispatch")
        self.assertTrue(by_name[0]["reviewed_witness"])
        self.assertEqual(by_name[0]["dispatch_path"][0]["offset"], 4)

    def test_witness_is_not_associated_with_other_functions(self):
        self.assertEqual(object_dispatch_taint.chains_for_function(
            self.profile(), "other", "0x9999"), [])

    def test_reviewed_command_witness_is_keep(self):
        chain = object_dispatch_taint.chains_for_function(
            self.profile(), "target_handler", "0x1234")[0]
        self.assertEqual(keep_rules.classify(chain), ("keep", ""))


if __name__ == "__main__":
    unittest.main()

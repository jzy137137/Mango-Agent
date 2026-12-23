"""Synthetic object-field / function-table reviewed witness tests."""
import json
import unittest
from pathlib import Path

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

    def test_validator_accepts_synthetic_witness(self):
        self.assertEqual(
            object_dispatch_taint.validate_object_dispatch_profile(self.profile()), [])

    def test_validator_reports_missing_fields(self):
        issues = object_dispatch_taint.validate_object_dispatch_profile({
            "object_dispatch_chains": [{"function": "target_handler"}],
        })
        self.assertTrue(any("source.api" in issue for issue in issues))
        self.assertTrue(any("sink.api" in issue for issue in issues))
        self.assertTrue(any("path" in issue for issue in issues))

    def test_repo_template_is_valid_json_and_has_witness_shape(self):
        path = Path(__file__).resolve().parents[1] / "data" / "api-profile.template.json"
        profile = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            object_dispatch_taint.validate_object_dispatch_profile(profile), [])


if __name__ == "__main__":
    unittest.main()

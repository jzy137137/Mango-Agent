import unittest

from mango.analysis import global_state_taint


class TestGlobalStateTaint(unittest.TestCase):
    def test_reviewed_global_state_witness_matches_by_function_or_address(self):
        profile = {"global_state_chains": [{
            "function": "consumer",
            "address": "0x430038",
            "source": {"api": "get_cgi", "kind": "external_direct",
                       "source_param": "wps_sta_enrollee_pin"},
            "sink": {"api": "system", "arguments": ["v3"], "via": "v3",
                     "sink_category": "cmdi"},
            "sink_verified": True,
            "path": [
                {"kind": "global_state_write", "function": "handler",
                 "global": "enrollee"},
                {"kind": "global_state_read", "function": "response_handler",
                 "global": "enrollee"},
                {"kind": "command_sink", "function": "consumer", "sink": "system"},
            ],
        }]}
        rows = global_state_taint.chains_for_function(profile, "consumer", "0x430038")
        self.assertEqual(len(rows), 1)
        chain = rows[0]
        self.assertEqual(chain["chain_engine"], "global_state")
        self.assertTrue(chain["reviewed_witness"])
        self.assertTrue(chain["sink_verified"])
        self.assertEqual(chain["source"]["source_param"], "wps_sta_enrollee_pin")
        self.assertEqual(chain["sink"]["sink_category"], "cmdi")
        self.assertEqual(len(chain["global_path"]), 3)
        self.assertEqual(global_state_taint.chains_for_function(profile, "other", "0x1"), [])

    def test_validate_reports_missing_source_sink_and_path(self):
        issues = global_state_taint.validate_global_state_profile(
            {"global_state_chains": [{"function": "x", "source": {},
                                      "sink": {}}]})
        self.assertTrue(any("source.api" in item for item in issues))
        self.assertTrue(any("sink.api" in item for item in issues))
        self.assertTrue(any("path" in item for item in issues))


if __name__ == "__main__":
    unittest.main()

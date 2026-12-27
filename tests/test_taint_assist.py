import json
import unittest
from unittest import mock

from mango.dynamic import taint_assist


class TestTaintAssist(unittest.TestCase):
    def test_build_messages_includes_taint_evidence(self):
        packet = {"function": "f", "allowed_params": ["ssid"],
                  "propagation_evidence": [{"api": "strcpy", "index": 10}],
                  "input_dependency": {"input_dependent": True},
                  "path_priority": {"score": 0.2}}
        msgs = taint_assist.build_taint_messages(packet)
        self.assertIn("taint", msgs[0]["content"])
        user = json.loads(msgs[1]["content"])
        self.assertTrue(user["input_dependency"]["input_dependent"])
        self.assertIn("propagation_evidence", user)

    def test_parse_taint_reply_validates_candidates(self):
        raw = json.dumps({
            "taint": "tainted", "confidence": 0.8,
            "reason": "propagation reaches strcpy", "required_fields": ["ssid"],
            "candidates": [
                {"param": "ssid", "value": "B" * 32, "reason": "sink input"},
                {"param": "not_allowed", "value": "x"},
            ],
        })
        out = taint_assist.parse_taint_reply(raw, allowed_params=["ssid"])
        self.assertEqual(out["taint"], "tainted")
        self.assertEqual(out["confidence"], 0.8)
        self.assertEqual(len(out["candidates"]), 1)
        self.assertEqual(len(out["rejected"]), 1)
        self.assertEqual(out["required_fields"], ["ssid"])

    def test_unknown_taint_verdict_is_normalized(self):
        out = taint_assist.parse_taint_reply(
            json.dumps({"taint": "maybe", "confidence": 2,
                        "candidates": []}), allowed_params=[])
        self.assertEqual(out["taint"], "unknown")
        self.assertEqual(out["confidence"], 1.0)

    def test_analyze_for_folder_uses_existing_evidence_packet(self):
        packet = {"function": "f", "allowed_params": ["ssid"],
                  "propagation_evidence": [{"api": "strcpy", "index": 10}]}
        reply = json.dumps({"taint": "tainted", "confidence": 0.7,
                            "candidates": [{"param": "ssid", "value": "B" * 32}]})
        with mock.patch.object(taint_assist.dynamic_poc_assist, "build_messages",
                               return_value=([], packet)):
            out = taint_assist.analyze_for_folder(
                "folder", {"chain_index": 2, "function": "f"},
                {"flow": {}}, lambda messages, max_tokens=None: reply)
        self.assertEqual(out["taint"], "tainted")
        self.assertEqual(out["chain_index"], 2)
        self.assertEqual(out["function"], "f")


if __name__ == "__main__":
    unittest.main()

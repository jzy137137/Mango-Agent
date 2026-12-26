import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic.repair_loop import (
    AutoRepairLoop, build_repair_messages, failure_signature,
)


class TestAutoRepairLoop(unittest.TestCase):
    def test_repair_until_formal_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            (root / "tmp").mkdir()
            initial = {"name": "bad", "goal": "g",
                       "probe": [{"name": "p"}],
                       "actions": [{"name": "noop", "steps": []}],
                       "acceptance": [{"kind": "file_exists", "path": "/tmp/ok"}]}
            repaired = {"name": "good", "goal": "g",
                        "probe": [{"name": "p"}],
                        "actions": [{"name": "write", "steps": [
                            {"kind": "write_text",
                             "args": {"path": "/tmp/ok", "text": "yes"}}]}],
                        "acceptance": [{"kind": "file_exists", "path": "/tmp/ok"}]}
            seen = []

            def chat(config, messages, max_tokens=None):
                seen.append(messages)
                return json.dumps(repaired)

            loop = AutoRepairLoop(root, {"facts": {}, "briefing": {}},
                                  initial, chat, max_rounds=2, max_tokens=100)
            result = loop.run()
            self.assertEqual(result["status"], "accepted")
            self.assertEqual(result["rounds"], 2)
            self.assertTrue((root / "tmp/ok").is_file())
            self.assertEqual(len(seen), 1)
            self.assertIn("previous_adapter", seen[0][1]["content"])

    def test_repair_prompt_contains_failure_and_acceptance_requirement(self):
        msgs = build_repair_messages(
            {"facts": {"x": 1}, "briefing": {}},
            {"name": "a"}, {"status": "step_failed", "history": []})
        self.assertIn("REPAIR MODE", msgs[0]["content"])
        self.assertIn("previous_adapter", msgs[1]["content"])

    def test_failure_signature_is_stable_for_same_failure(self):
        r1 = {"status": "step_failed", "failed_action": "start",
              "history": [{"step": {"kind": "wait_port"},
                           "result": {"ok": False, "error": "port timed out"}}]}
        r2 = json.loads(json.dumps(r1))
        self.assertEqual(failure_signature(r1), failure_signature(r2))
        r3 = json.loads(json.dumps(r1))
        r3["history"][0]["result"]["error"] = "connection refused"
        self.assertNotEqual(failure_signature(r1), failure_signature(r3))

    def test_prompt_contains_greenhouse_digest_and_previous_repairs(self):
        msgs = build_repair_messages(
            {"facts": {}, "briefing": {}}, {"name": "a"},
            {"status": "step_failed", "history": []},
            previous_repairs=[{"round": 1, "failure_signature": "sig-1"}],
            signature_repeated=True)
        self.assertIn("GREENHOUSE-DERIVED", msgs[0]["content"])
        user = json.loads(msgs[1]["content"])
        self.assertEqual(user["previous_repairs"][0]["failure_signature"], "sig-1")
        self.assertTrue(user["signature_repeated"])
        self.assertIn("failure_signature", user)

    def test_repair_history_records_repeated_signature(self):
        fail = {"status": "step_failed", "failed_action": "start",
                "history": [{"step": {"kind": "wait_port"},
                             "result": {"ok": False, "error": "port timed out"}}]}
        fixed = {"name": "good", "goal": "g", "probe": [{"name": "p"}],
                 "actions": [{"name": "a", "steps": []}]}
        loop = AutoRepairLoop(
            Path("/tmp/not-created"), {"facts": {}, "briefing": {}},
            {"name": "bad", "goal": "g", "probe": [{"name": "p"}],
             "actions": [{"name": "a", "steps": []}]},
            lambda *a, **k: json.dumps(fixed), max_rounds=2,
            attempt_fn=lambda adapter: json.loads(json.dumps(fail)))
        res = loop.run()
        self.assertEqual(res["status"], "budget_exhausted")
        self.assertEqual(len(res["repair_history"]), 2)
        self.assertTrue(res["repair_history"][1]["repeated"])
        self.assertTrue(res["trace"][1]["repeated_signature"])


if __name__ == "__main__":
    unittest.main()

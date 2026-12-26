import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic.repair_knowledge import RepairKnowledge
from mango.dynamic.repair_loop import AutoRepairLoop, failure_signature


class TestRepairKnowledge(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kb.json"
            kb = RepairKnowledge(path)
            kb.record_attempt("sig", "a1")
            kb.record_success("sig", "a2")
            kb.save()
            again = RepairKnowledge(path)
            e = again.lookup("sig")
            self.assertEqual(e["attempts"], 1)
            self.assertEqual(e["successes"], 1)
            self.assertEqual(e["last_adapter"], "a2")

    def test_auto_repair_loop_records_signature_knowledge(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kb.json"
            fail = {"status": "step_failed", "history": [
                {"step": {"kind": "wait_port", "args": {"port": 80}},
                 "result": {"ok": False, "error": "port timed out"}}]}
            good = {"name": "good", "goal": "g",
                    "probe": [{"kind": "wait_path", "args": {"path": "x"}}],
                    "actions": [{"name": "a", "steps": [
                        {"kind": "write_text", "args": {"path": "x", "text": "y"}}]}]}
            bad = dict(good, name="bad")
            seen_messages = []

            def chat(config, messages, max_tokens=None):
                seen_messages.append(messages)
                return json.dumps(good)

            loop = AutoRepairLoop(
                Path("/tmp/nonexistent"), {"facts": {}, "briefing": {}}, bad,
                chat, max_rounds=2,
                attempt_fn=lambda adapter: (fail if adapter.get("name") == "bad"
                                           else {"status": "accepted"}),
                knowledge_path=str(path))
            res = loop.run()
            self.assertEqual(res["status"], "accepted")
            entry = RepairKnowledge(path).lookup(failure_signature(fail))
            self.assertGreaterEqual(entry["attempts"], 1)
            self.assertEqual(entry["successes"], 1)
            self.assertEqual(entry["last_adapter"], "good")
            user = json.loads(seen_messages[0][1]["content"])
            self.assertIn("signature_knowledge", user)


if __name__ == "__main__":
    unittest.main()

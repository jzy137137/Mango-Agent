import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic.repair_loop import AutoRepairLoop, build_repair_messages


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


if __name__ == "__main__":
    unittest.main()

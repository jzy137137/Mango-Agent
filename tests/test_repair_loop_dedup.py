import copy
import json
import unittest

from mango.dynamic.repair_loop import (
    AutoRepairLoop, adapter_fingerprint, summarize_adapter_change,
)


class TestRepairChangeTracking(unittest.TestCase):
    def _adapter(self):
        return {"name": "a", "actions": [
            {"name": "one", "steps": [{"kind": "mkdir", "args": {"path": "/x"}}]},
            {"name": "two", "steps": [{"kind": "mkdir", "args": {"path": "/y"}}]},
        ]}

    def test_fingerprint_ignores_acceptance(self):
        a = self._adapter()
        b = dict(a)
        b["acceptance"] = [{"kind": "http_status", "status": 200}]
        self.assertEqual(adapter_fingerprint(a), adapter_fingerprint(b))

    def test_single_point_change_summary(self):
        old = self._adapter()
        new = copy.deepcopy(old)
        new["actions"][0]["steps"][0]["args"]["path"] = "/z"
        summary = summarize_adapter_change(old, new)
        self.assertEqual(summary["changed_fields"], ["actions"])
        self.assertEqual(summary["changed_actions"], ["one"])
        self.assertTrue(summary["single_point"])
        both = copy.deepcopy(old)
        both["actions"][0]["steps"][0]["args"]["path"] = "/z"
        both["actions"][1]["steps"][0]["args"]["path"] = "/w"
        self.assertFalse(summarize_adapter_change(old, both)["single_point"])

    def test_duplicate_adapter_stops_repair(self):
        adapter = {
            "name": "a", "goal": "test",
            "probe": [{"name": "p", "kind": "wait_path",
                       "args": {"path": "/tmp"}}],
            "actions": [{"name": "x", "steps": [
                {"kind": "mkdir", "args": {"path": "/tmp"}}]}],
            "other": {},
        }
        seen = []

        def attempt(item):
            seen.append(item)
            return {"status": "step_failed", "failed_action": "x",
                    "history": []}

        def chat(*args, **kwargs):
            return json.dumps(adapter)

        loop = AutoRepairLoop(
            "C:/nonexistent-repair-dedup", {"facts": {}, "briefing": {}},
            adapter, chat, max_rounds=3, attempt_fn=attempt,
            log=lambda *a: None)
        result = loop.run()
        self.assertEqual(result["status"], "duplicate_adapter")
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(len(seen), 1)
        self.assertTrue(result["repair_history"][0]["repair_change"]["changed_fields"] == [])


if __name__ == "__main__":
    unittest.main()

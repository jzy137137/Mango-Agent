import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from mango.dynamic.runtime_agent import (
    DirectorySnapshot,
    RuntimeAction,
    RuntimeAgent,
    RuntimeAgentError,
    chat_completion,
    extract_json_object,
)


class TestRuntimeAgent(unittest.TestCase):
    def test_chat_completion_uses_configured_proxy(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return (
                    '{"choices":[{"finish_reason":"stop",'
                    '"message":{"content":"OK"}}]}'
                ).encode("utf-8")

        opener = Mock()
        opener.open.return_value = Response()
        with patch("mango.dynamic.runtime_agent.urllib.request.build_opener",
                   return_value=opener) as build, \
                patch("mango.dynamic.runtime_agent.urllib.request.urlopen") as direct:
            content = chat_completion({
                "llm_base_url": "https://example.test/v1",
                "llm_model": "deepseek-chat",
                "llm_proxy": "http://127.0.0.1:7897",
                "api_key_env": "UNSET_TEST_KEY",
            }, [{"role": "user", "content": "hi"}], timeout=1)
        self.assertEqual(content, "OK")
        build.assert_called_once()
        opener.open.assert_called_once()
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_header("User-agent"), "Mango-Agent/1.0")
        direct.assert_not_called()

    def test_extract_json_from_fence_and_prose(self):
        self.assertEqual(
            extract_json_object('```json\n{"action":"fix","reason":"missing dir"}\n```'),
            {"action": "fix", "reason": "missing dir"},
        )
        self.assertEqual(
            extract_json_object('I will do this: {"action":"fix"} thanks'),
            {"action": "fix"},
        )
        with self.assertRaises(RuntimeAgentError):
            extract_json_object("no json here")

    def test_agent_runs_one_allowlisted_action_then_goal_check(self):
        state = {"done": False, "missing": "libjnap_setup.so"}
        calls = []

        def fix():
            state["done"] = True
            state["missing"] = None
            return {"ok": True}

        def chat(config, messages, max_tokens=None):
            calls.append(messages)
            return '{"action":"fix_tr069","reason":"missing libjnap","expect":"lib exists"}'

        agent = RuntimeAgent(
            {}, actions=[RuntimeAction("fix_tr069", "link libjnap",
                                       fix)], probe=lambda: dict(state),
            chat=chat, max_rounds=3)
        result = agent.run()
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["rounds"], 1)
        self.assertEqual(result["history"][0]["action"], "fix_tr069")
        self.assertEqual(result["history"][0]["result"], {"ok": True})
        self.assertIn("libjnap_setup.so", calls[0][1]["content"])

    def test_unavailable_action_is_rejected(self):
        agent = RuntimeAgent(
            {}, actions=[RuntimeAction("fix", "x", lambda: {})],
            probe=lambda: {"done": False},
            chat=lambda *a, **k: '{"action":"run_shell"}')
        result = agent.run()
        self.assertEqual(result["status"], "budget_exhausted")
        self.assertEqual(result["history"][0]["status"], "model-error")
        self.assertIn("unavailable action", result["history"][0]["error"])

    def test_destructive_action_blocked_unless_allowed(self):
        state = {"done": False}
        executed = []

        def destroy():
            executed.append(True)
            state["done"] = True
            return {"ok": True}

        agent = RuntimeAgent(
            {}, actions=[RuntimeAction("factory_reset", "danger", destroy,
                                       destructive=True)],
            probe=lambda: dict(state), allow_destructive=False,
            chat=lambda *a, **k: '{"action":"factory_reset"}')
        result = agent.run()
        self.assertEqual(result["status"], "budget_exhausted")
        self.assertEqual(executed, [])
        self.assertIn("destructive action blocked", result["history"][0]["error"])

    def test_max_rounds_and_goal_check(self):
        state = {"done": False}
        agent = RuntimeAgent(
            {}, actions=[RuntimeAction("noop", "do nothing", lambda: {"ok": True})],
            probe=lambda: dict(state), max_rounds=2,
            chat=lambda *a, **k: '{"action":"noop"}')
        result = agent.run()
        self.assertEqual(result["status"], "budget_exhausted")
        self.assertEqual(result["rounds"], 2)

    def test_directory_snapshot_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            (root / "original").write_text("data", encoding="utf-8")
            (root / "sub").mkdir()
            (root / "sub/file").write_text("x", encoding="utf-8")
            snap = DirectorySnapshot(root)
            snap.create()
            (root / "original").write_text("changed", encoding="utf-8")
            (root / "sub/file").unlink()
            snap.restore()
            self.assertEqual((root / "original").read_text(encoding="utf-8"), "data")
            self.assertTrue((root / "sub/file").is_file())


if __name__ == "__main__":
    unittest.main()

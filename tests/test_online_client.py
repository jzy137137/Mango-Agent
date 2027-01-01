import json
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from mango.dynamic.online_client import OnlineBudgetExceeded, OnlineChatClient


class TestOnlineChatClient(unittest.TestCase):
    def _reply(self):
        return {"choices": [{"finish_reason": "stop",
                             "message": {"content": '{"ok":true}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5,
                          "total_tokens": 15}}

    def test_calls_v1_endpoint_and_records_usage(self):
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com",
                                   "llm_model": "deepseek-chat"},
                                  max_calls=2, max_total_tokens=100)
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(self._reply()),
                               stderr="")
        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", return_value=fake) as run:
            out = client({}, [{"role": "user", "content": "hi"}], max_tokens=30)
        self.assertEqual(out, '{"ok":true}')
        self.assertTrue(run.call_args.args[0][-1].endswith(
            "https://api.deepseek.com/v1/chat/completions"))
        self.assertEqual(client.calls, 1)
        self.assertEqual(client.total_tokens, 15)
        self.assertEqual(client.usages[0]["total_tokens"], 15)

    def test_budget_blocks_after_max_calls(self):
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=1, max_total_tokens=1000)
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(self._reply()),
                               stderr="")
        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", return_value=fake):
            client({}, [{"role": "user", "content": "hi"}])
            with self.assertRaises(OnlineBudgetExceeded):
                client({}, [{"role": "user", "content": "again"}])

    def test_v1_base_is_not_doubled(self):
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com/v1"})
        self.assertEqual(client._endpoint("https://api.deepseek.com/v1"),
                         "https://api.deepseek.com/v1/chat/completions")

    def test_uses_configured_proxy_and_os_curl(self):
        client = OnlineChatClient({
            "llm_base_url": "https://api.deepseek.com",
            "llm_model": "deepseek-chat",
            "llm_proxy": "http://127.0.0.1:7897",
        }, max_calls=1, max_total_tokens=100)
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(self._reply()),
                               stderr="")
        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
                patch("subprocess.run", return_value=fake) as run:
            client({}, [{"role": "user", "content": "hi"}], max_tokens=30)
        command = run.call_args.args[0]
        self.assertIn("curl", command[0])
        self.assertIn("--proxy", command)
        self.assertEqual(command[command.index("--proxy") + 1],
                         "http://127.0.0.1:7897")

    def test_truncated_call_still_records_usage_and_partial(self):
        reply = {"choices": [{"finish_reason": "length",
                              "message": {"content": '{"partial": true'}}],
                 "usage": {"prompt_tokens": 10, "completion_tokens": 20,
                           "total_tokens": 30}}
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(reply), stderr="")
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=2, max_total_tokens=100,
                                  output_retries=0)
        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", return_value=fake):
            with self.assertRaises(RuntimeError):
                client({}, [{"role": "user", "content": "hi"}])
        self.assertEqual(client.calls, 1)
        self.assertEqual(client.total_tokens, 30)
        self.assertEqual(client.last_truncated_content, '{"partial": true')

    def test_retries_truncated_output_with_larger_token_budget_and_ledger(self):
        truncated = {"choices": [{"finish_reason": "length",
                                  "message": {"content": '{"partial": true'}}],
                     "usage": {"prompt_tokens": 10, "completion_tokens": 20,
                               "total_tokens": 30}}
        complete = self._reply()
        fakes = [
            SimpleNamespace(returncode=0, stdout=json.dumps(truncated), stderr=""),
            SimpleNamespace(returncode=0, stdout=json.dumps(complete), stderr=""),
        ]
        seen_max_tokens = []

        def run(command, **kwargs):
            payload_path = command[command.index("--data-binary") + 1].lstrip("@")
            payload = json.loads(open(payload_path, encoding="utf-8").read())
            seen_max_tokens.append(payload["max_tokens"])
            return fakes.pop(0)

        with tempfile.TemporaryDirectory() as tmp, \
             patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", side_effect=run):
            ledger = str(__import__("pathlib").Path(tmp) / "budget.json")
            client = OnlineChatClient(
                {"llm_base_url": "https://api.deepseek.com",
                 "llm_model": "deepseek-chat"},
                max_calls=3, max_total_tokens=100, ledger_path=ledger)
            out = client({}, [{"role": "user", "content": "hi"}], max_tokens=30)
            saved = json.loads(open(ledger, encoding="utf-8").read())
        self.assertEqual(out, '{"ok":true}')
        self.assertEqual(client.calls, 2)
        self.assertEqual(client.total_tokens, 45)
        self.assertEqual(seen_max_tokens[0], 30)
        self.assertGreater(seen_max_tokens[1], 30)
        self.assertLessEqual(seen_max_tokens[1], 58)
        self.assertEqual(saved["calls"], 2)
        self.assertEqual([item["outcome"] for item in saved["attempts"]],
                         ["truncated", "ok"])
        self.assertEqual(saved["attempts"][0]["finish_reason"], "length")
        self.assertEqual(saved["last_outcome"], "ok")

    def test_retries_empty_content_and_records_diagnostics(self):
        empty = {"choices": [{"finish_reason": "stop",
                              "message": {"content": "  "}}],
                 "usage": {"prompt_tokens": 10, "completion_tokens": 0,
                           "total_tokens": 10}}
        complete = self._reply()
        fakes = [
            SimpleNamespace(returncode=0, stdout=json.dumps(empty), stderr=""),
            SimpleNamespace(returncode=0, stdout=json.dumps(complete), stderr=""),
        ]
        with tempfile.TemporaryDirectory() as tmp, \
             patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", side_effect=lambda *a, **kw: fakes.pop(0)):
            ledger = str(__import__("pathlib").Path(tmp) / "budget.json")
            client = OnlineChatClient(
                {"llm_base_url": "https://api.deepseek.com"},
                max_calls=3, max_total_tokens=100, ledger_path=ledger)
            out = client({}, [{"role": "user", "content": "hi"}])
            saved = json.loads(open(ledger, encoding="utf-8").read())
        self.assertEqual(out, '{"ok":true}')
        self.assertEqual(client.calls, 2)
        self.assertEqual([item["outcome"] for item in saved["attempts"]],
                         ["empty", "ok"])
        self.assertEqual(saved["attempts"][0]["error"],
                         "online model returned empty content")

    def test_truncated_retry_is_bounded(self):
        truncated = {"choices": [{"finish_reason": "length",
                                  "message": {"content": '{"partial": true'}}],
                     "usage": {"prompt_tokens": 10, "completion_tokens": 20,
                               "total_tokens": 30}}
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(truncated), stderr="")
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=4, max_total_tokens=200,
                                  output_retries=1)
        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", return_value=fake) as run:
            with self.assertRaises(RuntimeError):
                client({}, [{"role": "user", "content": "hi"}], max_tokens=30)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(client.calls, 2)
        self.assertEqual(client.attempts[-1]["outcome"], "truncated")

    def test_completion_tokens_are_capped_by_remaining_budget(self):
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=2, max_total_tokens=50)
        client.calls = 1
        client.total_tokens = 35
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(self._reply()),
                               stderr="")
        captured = {}

        def run(command, **kwargs):
            payload_path = command[command.index("--data-binary") + 1].lstrip("@")
            captured.update(json.loads(open(payload_path, encoding="utf-8").read()))
            return fake

        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", side_effect=run):
            client({}, [{"role": "user", "content": "hi"}], max_tokens=1200)
        self.assertGreaterEqual(captured["max_tokens"], 1)
        self.assertLessEqual(captured["max_tokens"], 15)

    def test_prompt_too_large_for_token_budget_is_refused_before_call(self):
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=2, max_total_tokens=20)
        huge = "x" * 500
        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run") as run:
            with self.assertRaises(OnlineBudgetExceeded):
                client({}, [{"role": "user", "content": huge}])
        run.assert_not_called()
        self.assertEqual(client.calls, 0)

    def test_forwards_configured_llm_options(self):
        client = OnlineChatClient({
            "llm_base_url": "https://api.deepseek.com",
            "llm_options": {
                "response_format": {"type": "json_object"},
                "thinking": {"type": "disabled"},
            },
        }, max_calls=1, max_total_tokens=100)
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(self._reply()),
                               stderr="")
        captured = {}

        def run(command, **kwargs):
            payload_path = command[command.index("--data-binary") + 1].lstrip("@")
            captured.update(json.loads(open(payload_path, encoding="utf-8").read()))
            return fake

        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
                patch("subprocess.run", side_effect=run):
            client({}, [{"role": "user", "content": "hi"}], max_tokens=30)
        self.assertEqual(captured["response_format"], {"type": "json_object"})
        self.assertEqual(captured["thinking"], {"type": "disabled"})
        self.assertEqual(captured["max_tokens"], 30)

    def test_ledger_persists_budget_across_clients(self):
        reply = {"choices": [{"finish_reason": "stop",
                              "message": {"content": '{"ok":true}'}}],
                 "usage": {"prompt_tokens": 10, "completion_tokens": 5,
                           "total_tokens": 15}}
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(reply), stderr="")
        with tempfile.TemporaryDirectory() as tmp, \
             patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", return_value=fake):
            ledger = str(__import__("pathlib").Path(tmp) / "budget.json")
            c1 = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=2, max_total_tokens=30, ledger_path=ledger)
            c1({}, [{"role": "user", "content": "a"}])
            c2 = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=2, max_total_tokens=30, ledger_path=ledger)
            self.assertEqual(c2.calls, 1)
            c2({}, [{"role": "user", "content": "b"}])
            with self.assertRaises(OnlineBudgetExceeded):
                c2({}, [{"role": "user", "content": "c"}])
            saved = json.loads(open(ledger, encoding="utf-8").read())
            self.assertEqual(saved["calls"], 2)
            self.assertEqual(saved["total_tokens"], 30)


if __name__ == "__main__":
    unittest.main()

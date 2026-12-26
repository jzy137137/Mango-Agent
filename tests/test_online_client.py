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

    def test_truncated_call_still_records_usage_and_partial(self):
        reply = {"choices": [{"finish_reason": "length",
                              "message": {"content": '{"partial": true'}}],
                 "usage": {"prompt_tokens": 10, "completion_tokens": 20,
                           "total_tokens": 30}}
        fake = SimpleNamespace(returncode=0, stdout=json.dumps(reply), stderr="")
        client = OnlineChatClient({"llm_base_url": "https://api.deepseek.com"},
                                  max_calls=2, max_total_tokens=100)
        with patch("agent.model_settings",
                   return_value=("https://api.deepseek.com", "deepseek-chat", "k")), \
             patch("subprocess.run", return_value=fake):
            with self.assertRaises(RuntimeError):
                client({}, [{"role": "user", "content": "hi"}])
        self.assertEqual(client.calls, 1)
        self.assertEqual(client.total_tokens, 30)
        self.assertEqual(client.last_truncated_content, '{"partial": true')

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

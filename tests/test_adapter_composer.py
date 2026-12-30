import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic.adapter_composer import AdapterComposer
from mango.dynamic.discovery_agent import DiscoveryWorkspace
from mango.dynamic.runtime_agent import RuntimeAgentError


class TestAdapterComposer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "etc").mkdir()
        (self.root / "etc/service_httpd.sh").write_text("echo hi\n", encoding="utf-8")
        self.ws = DiscoveryWorkspace(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def _staged(self):
        return {"facts": {"library_paths": ["/usr/sbin/tr069"]},
                "briefing": {"dangling_symlinks": [], "jnap_action_urls": []}}

    def test_schema_valid_and_grounded_adapter(self):
        reply = ('{"name":"x","goal":"g",'
                 '"probe":[{"name":"p","kind":"file_exists","args":{}}],'
                 '"actions":[{"name":"a","description":"d","preconditions":[],'
                 '"effect":"e","steps":[{"kind":"mkdir","args":{"rel":"tmp"}}],'
                 '"evidence":[{"paths":["etc/service_httpd.sh"]}]}]}')
        comp = AdapterComposer({}, self.ws, chat=lambda *a, **k: reply)
        result = comp.compose(self._staged())
        self.assertEqual(result["status"], "adapter_proposed")
        self.assertTrue(result["accepted"])
        self.assertEqual(result["warnings"], [])

    def test_template_evidence_is_flagged(self):
        reply = ('{"name":"x","goal":"g","probe":[{"name":"p"}],'
                 '"actions":[{"name":"a","evidence":[{"paths":'
                 '["/etc/${SYSCFG_http_admin_password}"]}]}]}')
        comp = AdapterComposer({}, self.ws, chat=lambda *a, **k: reply)
        result = comp.compose(self._staged())
        self.assertEqual(result["status"], "adapter_proposed")
        self.assertFalse(result["accepted"])
        self.assertTrue(any("unresolved/template" in w for w in result["warnings"]))

    def test_invalid_adapter_is_rejected(self):
        comp = AdapterComposer({}, self.ws, chat=lambda *a, **k: '{"name":"only"}')
        result = comp.compose(self._staged())
        self.assertEqual(result["status"], "adapter_invalid")

    def test_login_form_hints_reach_composer_payload(self):
        seen = []
        staged = self._staged()
        staged["briefing"]["login_form_hints"] = [
            {"path": "www/login.asp", "forms": [{"action": "login.cgi"}],
             "base64_fields": ["login_name", "login_pass"]}]

        def chat(config, messages, max_tokens=None):
            seen.append(json.loads(messages[1]["content"]))
            return '{"name":"only"}'

        AdapterComposer({}, self.ws, chat=chat).compose(staged)
        self.assertEqual(
            seen[0]["briefing"]["login_form_hints"][0]["path"],
            "www/login.asp")

    def test_login_request_hints_reach_composer_payload(self):
        seen = []
        staged = self._staged()
        staged["briefing"]["login_request_hints"] = [{
            "path": "www/js/login.js", "endpoint": "/login/Auth",
            "method": "POST",
            "fields": [{"name": "username"}, {"name": "password",
                                               "transform": "md5"}],
        }]

        def chat(config, messages, max_tokens=None):
            seen.append(json.loads(messages[1]["content"]))
            return '{"name":"only"}'

        AdapterComposer({}, self.ws, chat=chat).compose(staged)
        self.assertEqual(
            seen[0]["briefing"]["login_request_hints"][0]["endpoint"],
            "/login/Auth")

    def test_composer_uses_configured_or_raised_token_budget(self):
        seen = []

        def chat(config, messages, max_tokens=None):
            seen.append(max_tokens)
            return '{"name":"only"}'

        AdapterComposer({"adapter_composer_max_tokens": 2400}, self.ws,
                        chat=chat).compose(self._staged())
        AdapterComposer({}, self.ws, chat=chat).compose(self._staged())
        self.assertEqual(seen, [2400, 2000])

    def test_composer_retries_truncated_output_with_larger_budget(self):
        seen = []
        reply = ('{"name":"x","goal":"g","probe":[{"name":"p","kind":"file_exists",'
                 '"args":{}}],"actions":[{"name":"a","description":"d",'
                 '"preconditions":[],"effect":"e","steps":[{"kind":"mkdir",'
                 '"args":{"rel":"tmp"}}],"evidence":[{"paths":'
                 '["etc/service_httpd.sh"]}]}]}')

        def chat(config, messages, max_tokens=None):
            seen.append(max_tokens)
            if len(seen) == 1:
                raise RuntimeAgentError(
                    "model output was truncated (finish_reason=length)")
            return reply

        result = AdapterComposer({}, self.ws, chat=chat).compose(self._staged())
        self.assertEqual(result["status"], "adapter_proposed")
        self.assertEqual(seen, [2000, 4000])


if __name__ == "__main__":
    unittest.main()

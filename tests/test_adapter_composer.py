import tempfile
import unittest
from pathlib import Path

from mango.dynamic.adapter_composer import AdapterComposer
from mango.dynamic.discovery_agent import DiscoveryWorkspace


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


if __name__ == "__main__":
    unittest.main()

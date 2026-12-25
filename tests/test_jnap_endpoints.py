import tempfile
import unittest
from pathlib import Path

from mango.dynamic.jnap_endpoints import discover_action_urls, find_actions_for_name


class TestJnapEndpointDiscovery(unittest.TestCase):
    def test_discover_and_match_action_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "setup_server.lua").write_text(
                "return {['http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed']=StopBlinkingNodeLed,\n"
                "['http://linksys.com/jnap/nodes/setup/GetVersionInfo']=GetVersionInfo}\n",
                encoding="utf-8",
            )
            urls = discover_action_urls(root)
            self.assertIn("http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed", urls)
            self.assertEqual(
                find_actions_for_name(urls, "_M.stopBlinkingNodeLed"),
                ["http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed"],
            )
            self.assertEqual(find_actions_for_name(urls, "NoSuchHandler"), [])


if __name__ == "__main__":
    unittest.main()

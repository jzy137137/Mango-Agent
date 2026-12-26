import tempfile
import unittest
from pathlib import Path

from mango.dynamic.discovery_agent import DiscoveryWorkspace
from mango.dynamic.staged_discovery import StagedDiscoveryAgent, choose_service_script


class TestStagedDiscovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "etc/init.d").mkdir(parents=True)
        (self.root / "etc/system_defaults").write_text(
            "http_admin_user=admin\n$http_admin_password=x\n", encoding="utf-8")
        (self.root / "etc/init.d/service_httpd.sh").write_text(
            "#!/bin/sh\nexport LD_LIBRARY_PATH=$LD_LIBRARY_PATH:/usr/sbin/tr069\n"
            "source /etc/init.d/syscfg_api.sh\nsyscfg get http_admin_user\n",
            encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_choose_service_script(self):
        self.assertEqual(choose_service_script({"init_scripts": [
            "SetDeviceMode.sh", "service_httpd.sh", "network.sh"]}),
            "etc/init.d/service_httpd.sh")
        self.assertIsNone(choose_service_script({"init_scripts": ["network.sh"]}))

    def test_facts_extraction_flow(self):
        seen = []
        fact_json = ('{"service_binary":null,"library_paths":["/usr/sbin/tr069"],'
                     '"sourced_files":["/etc/init.d/syscfg_api.sh"],'
                     '"config_files":[],"runtime_dirs":[],"syscfg_keys":["http_admin_user"],'
                     '"admin_auth_related":[],"missing_paths":[],"notes":[]}')

        def chat(config, messages, max_tokens=None):
            seen.append(messages[1]["content"])
            return fact_json

        agent = StagedDiscoveryAgent({}, DiscoveryWorkspace(self.root), chat=chat)
        result = agent.run()
        self.assertEqual(result["status"], "facts_extracted")
        self.assertEqual(result["service_script"], "etc/init.d/service_httpd.sh")
        self.assertEqual(result["facts"]["library_paths"], ["/usr/sbin/tr069"])
        self.assertIn("LD_LIBRARY_PATH", seen[0])
        self.assertIn("syscfg_api.sh", seen[0])

    def test_no_service_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent = StagedDiscoveryAgent({}, DiscoveryWorkspace(tmp), chat=lambda *a, **k: "{}")
            self.assertEqual(agent.run()["status"], "no_service_script")


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
from pathlib import Path

from mango.dynamic.discovery_agent import (
    DiscoveryWorkspace, build_rootfs_briefing,
)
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
        (self.root / "www").mkdir()
        (self.root / "www/login.asp").write_text(
            '<form action="login.cgi" method="post">'
            '<input type="hidden" name="login_name"></form>\n'
            '<script>get_by_id("login_name").value=encode_base64(x);</script>\n',
            encoding="utf-8")
        (self.root / "etc/nvram.default").write_text(
            "lan_ipaddr=192.168.0.1\n", encoding="utf-8")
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
        self.assertEqual(result["structured_context"]["schema"],
                         "mango-structured-context/1")
        self.assertEqual(result["structured_context"]["service_script"],
                         "etc/init.d/service_httpd.sh")
        self.assertEqual(result["briefing"]["login_form_hints"][0]["path"],
                         "www/login.asp")
        self.assertIn("login_request_hints", result["briefing"])
        self.assertTrue(any("lan_ipaddr" in line
                            for line in result["briefing"]["nvram_network_lines"]))

    def test_no_service_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent = StagedDiscoveryAgent({}, DiscoveryWorkspace(tmp), chat=lambda *a, **k: "{}")
            self.assertEqual(agent.run()["status"], "no_service_script")

    def test_truncated_facts_retry_with_more_tokens(self):
        from mango.dynamic.runtime_agent import RuntimeAgentError
        seen = []
        fact_json = '{"service_binary":null,"library_paths":[],"sourced_files":[],"config_files":[],"runtime_dirs":[],"syscfg_keys":[],"admin_auth_related":[],"missing_paths":[],"service_entrypoints":[],"notes":[]}'

        def chat(config, messages, max_tokens=None):
            seen.append(max_tokens)
            if len(seen) == 1:
                raise RuntimeAgentError("model output was truncated (finish_reason=length)")
            return fact_json

        agent = StagedDiscoveryAgent({}, DiscoveryWorkspace(self.root), chat=chat)
        self.assertEqual(agent.run()["status"], "facts_extracted")
        self.assertEqual(seen, [700, 1400])


class TestStartupCandidateDiscovery(unittest.TestCase):
    def test_sbin_rc_primary_init_fallback_when_no_rcs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = root / "rom/etc/init.d"
            d.mkdir(parents=True)
            (d / "hndmfg.sh").write_text("#!/bin/sh\necho mfg\n", encoding="utf-8")
            (root / "sbin").mkdir()
            (root / "sbin/rc").write_bytes(b"\x7fELFsbin rc httpd lighttpd")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            self.assertEqual(choose_service_script(b), "sbin/rc")
            c = next(c for c in b["startup_candidates"] if c["path"] == "sbin/rc")
            self.assertIn("primary-init", c["reasons"])

    def test_sbin_rc_not_added_when_rcs_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/rc.d").mkdir(parents=True)
            (root / "etc/rc.d/rcS").write_text("#!/bin/sh\nrc init\n", encoding="utf-8")
            (root / "sbin").mkdir()
            (root / "sbin/rc").write_bytes(b"httpd")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            self.assertNotIn("sbin/rc", [c["path"] for c in b["startup_candidates"]])
    def test_etc_ro_init_script_is_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = root / "etc_ro/init.d"
            d.mkdir(parents=True)
            (d / "rcS").write_text(
                "#!/bin/sh\n# old comment httpd\nhttpd -h /www &\n",
                encoding="utf-8")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            self.assertIn("etc_ro/init.d/rcS", b["etc_ro_init_scripts"])
            self.assertEqual(choose_service_script(b), "etc_ro/init.d/rcS")
            c = b["startup_candidates"][0]
            self.assertIn("content:httpd", c["reasons"])

    def test_inittab_sysinit_path_is_a_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/rc.sh").write_text(
                "#!/bin/sh\nlighttpd -f /etc/lighttpd.conf\n", encoding="utf-8")
            (root / "etc/inittab").write_text(
                "::sysinit:/etc/rc.sh\n", encoding="utf-8")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            self.assertIn("etc/rc.sh", b["inittab_sysinit_paths"])
            self.assertEqual(choose_service_script(b), "etc/rc.sh")

    def test_comments_do_not_add_content_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = root / "etc/rc.d"
            d.mkdir(parents=True)
            (d / "rcS").write_text(
                "#!/bin/sh\n# httpd lighttpd nginx\n", encoding="utf-8")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            c = next(c for c in b["startup_candidates"]
                     if c["path"] == "etc/rc.d/rcS")
            self.assertFalse(any(r.startswith("content:")
                                 for r in c["reasons"]))

    def test_three_colon_inittab_sysinit_is_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/rc.sh").write_text(
                "#!/bin/sh\nwebs -d\n", encoding="utf-8")
            (root / "etc/inittab").write_text(
                ":::sysinit:/etc/rc.sh\n", encoding="utf-8")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            self.assertIn("etc/rc.sh", b["inittab_sysinit_paths"])
            self.assertEqual(choose_service_script(b), "etc/rc.sh")

    def test_etc_tmp_init_d_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d = root / "etc.tmp/init.d"
            d.mkdir(parents=True)
            (d / "rcS").write_text("#!/bin/sh\nmount -a\n", encoding="utf-8")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            self.assertIn("etc.tmp/init.d/rcS", b["alternate_init_scripts"])
            self.assertEqual(choose_service_script(b), "etc.tmp/init.d/rcS")

    def test_missing_inittab_path_is_not_chosen(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/inittab").write_text(
                ":::sysinit:/etc/rc.sh\n", encoding="utf-8")
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            c = next(c for c in b["startup_candidates"]
                     if c["path"] == "etc/rc.sh")
            self.assertFalse(c["exists"])
            self.assertIsNone(choose_service_script(b))


if __name__ == "__main__":
    unittest.main()

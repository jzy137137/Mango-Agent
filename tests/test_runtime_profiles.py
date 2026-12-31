import tempfile
import unittest
from pathlib import Path

from mango.dynamic.discovery_agent import DiscoveryWorkspace, build_rootfs_briefing
from mango.dynamic.runtime_profiles import detect_runtime_profiles


class TestRuntimeProfiles(unittest.TestCase):
    def test_tenda_profile_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "etc_ro/init.d").mkdir(parents=True)
            (root / "bin/cfmd").write_text("x", encoding="utf-8")
            (root / "etc_ro/init.d/rcS").write_text("x", encoding="utf-8")
            (root / "webroot_ro").mkdir()
            (root / "webroot_ro/nvram_default.cfg").write_text(
                "quiet=1", encoding="utf-8")
            p = detect_runtime_profiles(root)
            self.assertEqual([x["id"] for x in p], ["tenda_cfmd_nvram"])
            self.assertTrue(p[0]["host_assets"])
            b = build_rootfs_briefing(DiscoveryWorkspace(root))
            self.assertEqual(b["runtime_profiles"][0]["id"], "tenda_cfmd_nvram")

    def test_edimax_profile_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "etc.tmp/init.d").mkdir(parents=True)
            (root / "bin/webs").write_text("x", encoding="utf-8")
            (root / "etc.tmp/init.d/rcS").write_text("x", encoding="utf-8")
            self.assertEqual(
                [x["id"] for x in detect_runtime_profiles(root)],
                ["edimax_boa_webs"])

    def test_tew818_profile_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/sbin").mkdir(parents=True)
            (root / "usr/lib").mkdir(parents=True)
            (root / "sbin").mkdir()
            (root / "wrt54g-linux").mkdir()
            (root / "usr/sbin/httpd").write_text("x", encoding="utf-8")
            (root / "sbin/rc").write_text("x", encoding="utf-8")
            (root / "usr/lib/libnvram.so").write_text("x", encoding="utf-8")
            profiles = {x["id"]: x for x in detect_runtime_profiles(root)}
            self.assertIn("tew818_httpd_nvram", profiles)
            profile = profiles["tew818_httpd_nvram"]
            self.assertTrue(profile["host_assets"])
            self.assertIn("ensure_dummy_interface br0 192.168.10.1/24",
                          profile["required_steps"])

    def test_linksys_jnap_profile_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/sbin").mkdir(parents=True)
            (root / "usr/local/lib/lua/5.1").mkdir(parents=True)
            (root / "lib").mkdir()
            (root / "etc").mkdir()
            for rel in ("usr/sbin/jnap", "usr/sbin/lighttpd",
                        "usr/local/lib/lua/5.1/setup.lua", "lib/libhdk.so"):
                (root / rel).write_text("x", encoding="utf-8")
            (root / "etc/system_defaults").write_text(
                "@device_model_name=MBE7000\n", encoding="utf-8")
            profiles = {x["id"]: x for x in detect_runtime_profiles(root)}
            self.assertIn("linksys_jnap_lighttpd", profiles)
            profile = profiles["linksys_jnap_lighttpd"]
            self.assertEqual(profile["port"], 8085)
            self.assertTrue(profile["host_assets"])
            self.assertTrue(any("syseventd" in step
                                for step in profile["required_steps"]))
            self.assertTrue(any("CheckAdminPassword3" in step
                                for step in profile["required_steps"]))
            (root / "etc/system_defaults").write_text(
                "@device_model_name=MX6200\n", encoding="utf-8")
            profiles = {x["id"]: x for x in detect_runtime_profiles(root)}
            self.assertEqual(profiles["linksys_jnap_lighttpd"]["port"], 8086)
            steps = profiles["linksys_jnap_lighttpd"]["required_steps"]
            self.assertTrue(any("admin_auth_failed_limit 5" in step for step in steps))
            self.assertTrue(any("jnap_auth_failed_attempts 0" in step for step in steps))
            self.assertTrue(any("syseventd.pid" in step for step in steps))
            self.assertTrue(any("write_text /tmp/linksys_unlock.lua" in step
                                for step in steps))
            self.assertTrue(any('cgi.assign = ( ".cgi" => "" )' in step
                                for step in steps))

    def test_dlink_m60_profile_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/sbin").mkdir()
            (root / "boot").mkdir()
            (root / "usr/bin/httpd").write_text("x", encoding="utf-8")
            (root / "usr/sbin/csmanuds").write_text("x", encoding="utf-8")
            (root / "boot/www.tgz").write_text("x", encoding="utf-8")
            profiles = {x["id"]: x for x in detect_runtime_profiles(root)}
            self.assertIn("dlink_m60_aarch64_csman", profiles)
            profile = profiles["dlink_m60_aarch64_csman"]
            self.assertTrue(profile["host_assets"])
            self.assertTrue(any("www.tgz" in step
                                for step in profile["required_steps"]))
            self.assertTrue(any("csmanuds" in step
                                for step in profile["required_steps"]))
            self.assertTrue(any("192.168.0.1" in step
                                for step in profile["required_steps"]))


if __name__ == "__main__":
    unittest.main()

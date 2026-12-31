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


if __name__ == "__main__":
    unittest.main()

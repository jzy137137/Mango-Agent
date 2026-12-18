import os
import tempfile
import unittest
from pathlib import Path

from mango.core import components


class TestComponents(unittest.TestCase):
    def test_reads_os_release_and_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "var/lib/opkg").mkdir(parents=True)
            (root / "etc/openwrt_release").write_text(
                "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.3'\n", encoding="utf-8")
            (root / "var/lib/opkg/status").write_text(
                "Package: busybox\nVersion: 1.36.1\n\nPackage: dropbear\nVersion: 2022.82\n",
                encoding="utf-8")
            data = components.discover(str(root))
        names = {item["name"]: item["version"] for item in data["components"]}
        self.assertEqual(names.get("OpenWrt"), "23.05.3")
        self.assertEqual(names.get("busybox"), "1.36.1")
        self.assertTrue(data["coverage"]["os_files"])

    def test_unknown_version_is_not_invented(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/os-release").write_text("ID=test\n", encoding="utf-8")
            data = components.discover(str(root))
        self.assertTrue(data["components"])
        self.assertIn(data["components"][0]["version"], {"unknown", ""})

    def test_binary_version_skips_ipv4(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "bin/httpd").write_bytes(b"V15.03.05.19 0.0.0.0 192.168.0.1")
            data = components.discover(str(root))
            context = components.device_context(str(root), vendor="tenda",
                                                products=["ac15", "ac15_firmware"])
        versions = {item["version"] for item in data["components"]}
        self.assertIn("15.03.05.19", versions)
        self.assertNotIn("0.0.0.0", versions)
        self.assertEqual(context["version"], "15.03.05.19")


if __name__ == "__main__":
    unittest.main()

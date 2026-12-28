import tempfile
import unittest
from pathlib import Path

from mango.dynamic.discovery_agent import extract_network_host_hints


class TestNetworkHostHints(unittest.TestCase):
    def test_lan_ip_from_default_cfg(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "webroot_ro").mkdir()
            (root / "webroot_ro/default.cfg").write_text(
                "dhcps.dns1=192.168.0.1\n"
                "wan.ip=10.0.0.2\n"
                "lan.ip=192.168.0.1\n"
                "lan.netmask=255.255.255.0\n",
                encoding="utf-8")
            hits = extract_network_host_hints(root)
            self.assertTrue(hits)
            self.assertEqual(hits[0]["host"], "192.168.0.1")
            self.assertEqual(hits[0]["key"], "lan.ip")
            self.assertEqual(hits[0]["source"], "webroot_ro/default.cfg")
            self.assertNotIn("10.0.0.2", [h["host"] for h in hits])

    def test_invalid_and_loopback_are_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "default.cfg").write_text(
                "lan.ip=0.0.0.0\nlan2.ip=127.0.0.1\nlan3.ip=999.1.1.1\n",
                encoding="utf-8")
            self.assertEqual(extract_network_host_hints(root), [])


if __name__ == "__main__":
    unittest.main()

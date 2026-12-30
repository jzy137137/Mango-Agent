import tempfile
import unittest
from pathlib import Path

from mango.dynamic import nvram_defaults


def _records(text: str) -> dict[str, str]:
    values = {}
    for record in text.split("\x00"):
        if "=" not in record:
            continue
        key, value = record.split("=", 1)
        values[key] = value
    return values


class TestNvramDefaults(unittest.TestCase):
    def test_generate_uses_rootfs_defaults_and_adds_mac_placeholders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            defaults = root / "webroot_ro"
            defaults.mkdir()
            (defaults / "nvram_default.cfg").write_text(
                "# comment\nlan_ifname=br0\ninvalid-line\n",
                encoding="utf-8")
            (defaults / "default.cfg").write_text(
                "lan_ifname=br0\nextra=1\n", encoding="utf-8")
            out = nvram_defaults.generate_from_rootfs(root)
            self.assertEqual(out["status"], "generated")
            self.assertEqual(out["sources_used"], [
                "webroot_ro/nvram_default.cfg",
                "webroot_ro/default.cfg",
            ])
            self.assertEqual(out["invalid_lines"], 1)
            self.assertEqual(out["synthetic_keys"], [
                "et0macaddr", "0:macaddr", "1:macaddr"])
            self.assertEqual(len(out["sha256"]), 64)
            self.assertEqual(out["bytes"],
                             len(out["text"].encode("utf-8")))
            values = _records(out["text"])
            self.assertEqual(values["lan_ifname"], "br0")
            self.assertEqual(values["extra"], "1")
            self.assertEqual(values["et0macaddr"], "00:11:22:33:44:55")
            self.assertEqual(values["0:macaddr"], "00:11:22:33:44:56")
            self.assertEqual(values["1:macaddr"], "00:11:22:33:44:57")
            self.assertEqual(out["keys"], len(values))

    def test_existing_mac_base_is_preserved_and_derived(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            defaults = root / "webroot_ro"
            defaults.mkdir()
            (defaults / "nvram_default.cfg").write_text(
                "et0macaddr=AA:BB:CC:DD:EE:00\n", encoding="utf-8")
            out = nvram_defaults.generate_from_rootfs(root)
            values = _records(out["text"])
            self.assertEqual(values["et0macaddr"], "AA:BB:CC:DD:EE:00")
            self.assertEqual(values["0:macaddr"], "AA:BB:CC:DD:EE:01")
            self.assertEqual(values["1:macaddr"], "AA:BB:CC:DD:EE:02")
            self.assertEqual(out["synthetic_keys"], [
                "0:macaddr", "1:macaddr"])

    def test_existing_mac_values_are_not_rewritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            defaults = root / "webroot_ro"
            defaults.mkdir()
            (defaults / "nvram_default.cfg").write_text(
                "et0macaddr=10:20:30:40:50:60\n"
                "0:macaddr=10:20:30:40:50:70\n"
                "1:macaddr=10:20:30:40:50:80\n", encoding="utf-8")
            out = nvram_defaults.generate_from_rootfs(root)
            values = _records(out["text"])
            self.assertEqual(values["0:macaddr"], "10:20:30:40:50:70")
            self.assertEqual(values["1:macaddr"], "10:20:30:40:50:80")
            self.assertEqual(out["synthetic_keys"], [])

    def test_missing_defaults_returns_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = nvram_defaults.generate_from_rootfs(tmp)
            self.assertEqual(out["status"], "unavailable")
            self.assertEqual(out["keys"], 0)
            self.assertEqual(out["text"], "")
            self.assertEqual(out["synthetic_keys"], [])


if __name__ == "__main__":
    unittest.main()

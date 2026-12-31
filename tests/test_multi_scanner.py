import tempfile
import unittest
from pathlib import Path

from mango.tools import multi_scanner


class TestMultiScanner(unittest.TestCase):
    def test_credential_scan_finds_admin_admin_without_a_target_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr" / "bin").mkdir(parents=True)
            (root / "usr" / "bin" / "commander").write_bytes(
                b"\x00admin:admin\x00port 1883\x00")
            hits = multi_scanner.scan_credentials(root)
            self.assertTrue(hits)
            self.assertEqual(hits[0]["match"], "admin:admin")
            self.assertIn("commander", hits[0]["file"])

    def test_credential_scan_returns_empty_for_clean_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir(parents=True)
            (root / "etc" / "readme.txt").write_text("hello world", encoding="utf-8")
            self.assertEqual(multi_scanner.scan_credentials(root), [])

    def test_optional_lua_class_reports_script_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr" / "local" / "lib" / "lua" / "5.1").mkdir(parents=True)
            (root / "usr" / "local" / "lib" / "lua" / "5.1" / "setup.lua").write_text(
                "function _M.stopBlinkingNodeLed(sc, input)\n"
                "  local delayTimer = input.delayTimer\n"
                "  os.execute('run '..delayTimer)\n"
                "end\n", encoding="utf-8")
            binary = root / "bin" / "jnap"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"\x7fELF")
            out = root / "multi-scan.json"
            result = multi_scanner.scan({}, binary, root, out, classes=["lua"])
            lua = result["results"]["lua-script"]
            self.assertEqual(lua["class"], "lua-script")
            self.assertEqual(lua["candidate_count"], 1)
            self.assertEqual(lua["candidates"][0]["sink"], "os.execute")
            self.assertTrue(out.is_file())


if __name__ == "__main__":
    unittest.main()

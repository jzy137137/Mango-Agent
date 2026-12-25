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


if __name__ == "__main__":
    unittest.main()

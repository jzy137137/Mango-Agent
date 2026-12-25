import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import m32_runtime_auth


class TestM32RuntimeAuth(unittest.TestCase):
    def test_mode_patch_bytes_replace_only_mode_function(self):
        original = bytes(range(256)) * ((m32_runtime_auth.MODE_FILE_OFFSET // 256) + 1)
        patched = m32_runtime_auth.apply_mode_patch(original)
        off = m32_runtime_auth.MODE_FILE_OFFSET
        self.assertEqual(patched[off:off + 8], m32_runtime_auth.MODE_PATCH_BYTES)
        self.assertEqual(patched[:off], original[:off])
        self.assertEqual(patched[off + 8:], original[off + 8:])
        self.assertNotEqual(patched, original)

    def test_mode_patch_bytes_are_mov_w0_40_ret(self):
        # AArch64 little endian: mov w0,#0x40 ; ret
        self.assertEqual(m32_runtime_auth.MODE_PATCH_BYTES,
                         bytes.fromhex("00088052c0035fd6"))

    def test_detect_profile_selects_by_httpd_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            httpd = root / "usr" / "bin" / "httpd"
            httpd.parent.mkdir(parents=True)
            httpd.write_bytes(b"test-httpd")
            sha = hashlib.sha256(b"test-httpd").hexdigest()
            with patch.dict(m32_runtime_auth.PROFILES,
                            {"test": {"name": "test", "httpd_sha256": sha}}, clear=True):
                self.assertEqual(m32_runtime_auth.detect_profile(root)["name"], "test")

    def test_m32_scenario_registered(self):
        self.assertIn("auth-logic-sub423160", m32_runtime_auth.SCENARIOS)


if __name__ == "__main__":
    unittest.main()

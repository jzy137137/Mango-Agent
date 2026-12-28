import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic.runtime_profiles import detect_runtime_profiles


class TestRuntimeProfileGuard(unittest.TestCase):
    def _root(self, tmp):
        root = Path(tmp) / "rootfs"
        for rel in ("bin/cfmd", "bin/httpd", "etc_ro/init.d/rcS"):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x", encoding="utf-8")
        (root / "webroot_ro").mkdir(parents=True, exist_ok=True)
        return root

    def test_ac20_like_without_nvram_default_does_not_match_tenda_profile(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._root(td)
            ids = [x.get("id") for x in detect_runtime_profiles(root)]
            self.assertNotIn("tenda_cfmd_nvram", ids)
            self.assertNotIn("learned-275001474b", ids)

    def test_tenda_like_with_nvram_default_matches(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._root(td)
            (root / "webroot_ro/nvram_default.cfg").write_text("quiet=1", encoding="utf-8")
            ids = [x.get("id") for x in detect_runtime_profiles(root)]
            self.assertIn("tenda_cfmd_nvram", ids)
            self.assertIn("learned-275001474b", ids)


if __name__ == "__main__":
    unittest.main()

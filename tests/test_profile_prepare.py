import os
import tempfile
import unittest
from pathlib import Path

from mango.observation import profile_prepare


class TestProfilePrepare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "rootfs"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_ensure_dir_and_path_escape(self):
        profile_prepare.ensure_dir(self.root, "/var/log")
        self.assertTrue((self.root / "var" / "log").is_dir())
        with self.assertRaises(ValueError):
            profile_prepare.resolve_path(self.root, "/../outside")
        with self.assertRaises(ValueError):
            profile_prepare.ensure_dir(self.root, "/var/../../outside")

    def test_prepare_dirs_copy_and_chmod(self):
        (self.root / "etc").mkdir()
        (self.root / "etc" / "nvram.default").write_text("defaults\n")
        (self.root / "bin").mkdir()
        (self.root / "bin" / "httpd").write_bytes(b"binary")
        profile = {
            "prep": {
                "dirs": ["/var/run", "/var/tmp", "/tmp"],
                "copy": [{"from": "/etc/nvram.default",
                          "to": "/var/etc/nvram.conf", "mode": "0666"}],
                "chmod": ["/bin/httpd", "/bin"],
            }
        }
        changes = profile_prepare.prepare(self.root, profile)
        self.assertTrue((self.root / "var" / "run").is_dir())
        self.assertTrue((self.root / "var" / "tmp").is_dir())
        self.assertTrue((self.root / "tmp").is_dir())
        copied = self.root / "var" / "etc" / "nvram.conf"
        self.assertEqual(copied.read_text(), "defaults\n")
        self.assertTrue(any(item.get("action") == "copy" for item in changes))
        if os.name == "posix":
            self.assertTrue(os.access(self.root / "bin" / "httpd", os.X_OK))

    def test_var_symlink_is_followed_inside_rootfs(self):
        (self.root / "tmp").mkdir()
        try:
            os.symlink("tmp/var", self.root / "var")
        except OSError as exc:
            self.skipTest(f"当前环境不能创建符号链接：{exc}")
        profile_prepare.ensure_dir(self.root, "/var/log")
        self.assertTrue((self.root / "tmp" / "var" / "log").is_dir())
        self.assertTrue((self.root / "var").is_symlink())

    def test_prepare_records_outside_path_as_error(self):
        changes = profile_prepare.prepare(
            self.root, {"prep": {"dirs": ["/../outside"]}})
        self.assertTrue(any(item.get("action") == "error" for item in changes))
        self.assertFalse((self.root.parent / "outside").exists())

    def test_reset_collection_truncates_and_removes(self):
        (self.root / "var" / "log").mkdir(parents=True)
        (self.root / "var" / "log" / "messages").write_bytes(b"old\n")
        (self.root / "dev").mkdir()
        (self.root / "dev" / "log").write_bytes(b"stale")
        result = profile_prepare.reset_collection(self.root, {
            "files": ["/var/log/messages"],
            "create": ["/var/log/messages"],
            "remove": ["/dev/log"],
        })
        self.assertEqual((self.root / "var" / "log" / "messages").read_bytes(), b"")
        self.assertFalse((self.root / "dev" / "log").exists())
        self.assertEqual(result["created"][0]["from_bytes"], 4)
        self.assertIn("/dev/log", result["removed"])


if __name__ == "__main__":
    unittest.main()

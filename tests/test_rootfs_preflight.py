import os
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import rootfs_preflight


class TestRootfsPreflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "rootfs"
        for name in ("etc", "bin", "sbin", "usr/bin", "lib"):
            (self.root / name).mkdir(parents=True)
        (self.root / "bin" / "busybox").write_bytes(b"ELF-not-even-needed")

    def tearDown(self):
        self.tmp.cleanup()

    def kinds(self, report):
        return {item["kind"] for item in report["findings"]}

    def test_zero_byte_library_and_executable_are_errors(self):
        (self.root / "lib" / "libz.so.1").write_bytes(b"")
        (self.root / "usr" / "bin" / "httpd").write_bytes(b"")
        report = rootfs_preflight.check_rootfs(self.root)
        self.assertEqual(report["status"], "error")
        self.assertIn("zero_byte_library", self.kinds(report))
        self.assertIn("zero_byte_executable", self.kinds(report))
        self.assertEqual(report["summary"]["error"], 2)

    def test_missing_execute_bit_is_visible_on_posix(self):
        tool = self.root / "bin" / "tool"
        data = bytearray(20)
        data[:4] = b"\x7fELF"
        data[4] = 1
        data[5] = 1
        data[16:18] = (2).to_bytes(2, "little")
        tool.write_bytes(bytes(data))
        os.chmod(tool, 0o644)
        report = rootfs_preflight.check_rootfs(self.root)
        if os.name == "nt":
            self.assertFalse(report["checks_supported"]["execute_bits"])
            self.assertNotIn("missing_execute_bit", self.kinds(report))
        else:
            self.assertTrue(report["checks_supported"]["execute_bits"])
            self.assertIn("missing_execute_bit", self.kinds(report))

    def test_broken_symlink_is_reported_inside_rootfs(self):
        link = self.root / "bin" / "broken-link"
        try:
            os.symlink("not-present-target", link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this filesystem")
        report = rootfs_preflight.check_rootfs(self.root)
        self.assertIn("broken_symlink", self.kinds(report))
        self.assertEqual(report["summary"]["symlinks"], 1)

    def test_absolute_symlink_is_resolved_against_rootfs(self):
        (self.root / "etc" / "present.conf").write_text("ok", encoding="utf-8")
        link = self.root / "bin" / "absolute-link"
        try:
            os.symlink("/etc/present.conf", link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this filesystem")
        report = rootfs_preflight.check_rootfs(self.root)
        self.assertNotIn("broken_symlink", self.kinds(report))
        self.assertNotIn("symlink_escapes_root", self.kinds(report))

    def test_missing_rootfs_is_an_error(self):
        report = rootfs_preflight.check_rootfs(self.root / "absent")
        self.assertEqual(report["status"], "error")
        self.assertIn("missing_rootfs", self.kinds(report))


if __name__ == "__main__":
    unittest.main()

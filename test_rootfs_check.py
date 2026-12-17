"""Tests for vendor *_ro rootfs layout diagnosis."""
import tempfile
import unittest
from pathlib import Path

from tools import rootfs_check


class TestRootfsCheck(unittest.TestCase):
    def _rootfs(self, folder):
        root = Path(folder) / 'rootfs'
        (root / 'bin').mkdir(parents=True)
        for name in ('sbin', 'lib', 'usr'):
            (root / name).mkdir()
        (root / 'bin' / 'httpd').write_bytes(b'\x7fELF' + b'\x00' * 12)
        (root / 'etc_ro' / 'init.d').mkdir(parents=True)
        (root / 'etc_ro' / 'init.d' / 'rcS').write_text(
            'cp -rf /etc_ro/* /etc/\ncp -rf /webroot_ro/* /webroot/\n', encoding='utf-8')
        (root / 'webroot_ro').mkdir()
        (root / 'webroot_ro' / 'index.html').write_text('ok', encoding='utf-8')
        return root

    def test_vendor_ro_layout_and_view(self):
        with tempfile.TemporaryDirectory() as folder:
            root = self._rootfs(folder)
            info = rootfs_check.inspect(root)
            self.assertEqual(info['layout'], 'vendor_ro')
            self.assertEqual(info['aliases'], {'etc': 'etc_ro', 'webroot': 'webroot_ro'})
            self.assertEqual(info['file_count'], 3)
            self.assertEqual(info['elf_count'], 1)
            self.assertTrue(info['boot_copy_hints'])
            self.assertEqual(info['missing_standard'], ['etc'])
            view = Path(folder) / 'view'
            made = rootfs_check.make_view(root, view)
            self.assertTrue((view / 'etc').is_dir())
            self.assertTrue((view / 'webroot').is_dir())
            self.assertTrue((view / 'bin' / 'httpd').is_file())
            self.assertEqual(made['aliases'], info['aliases'])
            # original rootfs remains untouched
            self.assertFalse((root / 'etc').exists())


if __name__ == '__main__':
    unittest.main()

import tempfile
import unittest
from pathlib import Path
import os
from unittest.mock import patch

from mango.dynamic.adapter_executor import AdapterExecutor


class _FakeProc:
    pid = 12345

    def poll(self):
        return None


class TestAdapterStartProcessCwd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "www").mkdir()
        (self.root / "sbin").mkdir()
        (self.root / "sbin/httpd").write_text("", encoding="utf-8")
        (self.root / "qemu-mips-static").write_text("", encoding="utf-8")
        self.exe = AdapterExecutor(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_start_process_with_cwd_uses_skip_chdir_and_host_cwd(self):
        with patch("mango.dynamic.adapter_executor.subprocess.Popen",
                   return_value=_FakeProc()) as pop, \
             patch("mango.dynamic.adapter_executor.time.sleep"):
            res = self.exe.step_start_process({"argv": ["/sbin/httpd"],
                                               "cwd": "/www"})
        self.assertTrue(res["ok"])
        cmd = pop.call_args.args[0]
        self.assertEqual(cmd, ["/qemu-mips-static", "/sbin/httpd"])
        preexec = pop.call_args.kwargs["preexec_fn"]
        with patch.object(os, "chroot", create=True) as chroot, \
             patch.object(os, "chdir") as chdir:
            preexec()
        chroot.assert_called_once_with(str(self.root))
        chdir.assert_called_once_with("/www")

    def test_start_process_without_cwd_keeps_old_chroot_command(self):
        with patch("mango.dynamic.adapter_executor.subprocess.Popen",
                   return_value=_FakeProc()) as pop, \
             patch("mango.dynamic.adapter_executor.time.sleep"):
            res = self.exe.step_start_process({"argv": ["/sbin/httpd"]})
        self.assertTrue(res["ok"])
        cmd = pop.call_args.args[0]
        self.assertEqual(cmd[:2], ["chroot", str(self.root)])
        self.assertNotIn("preexec_fn", pop.call_args.kwargs)

    def test_start_process_with_cwd_without_qemu_uses_host_loader(self):
        (self.root / "qemu-mips-static").unlink()
        with patch("mango.dynamic.adapter_executor.subprocess.Popen",
                   return_value=_FakeProc()) as pop, \
             patch("mango.dynamic.adapter_executor.time.sleep"):
            res = self.exe.step_start_process({"argv": ["/sbin/httpd"],
                                               "cwd": "/www"})
        self.assertTrue(res["ok"])
        self.assertEqual(pop.call_args.args[0], ["/sbin/httpd"])
        self.assertIn("preexec_fn", pop.call_args.kwargs)

    def test_preflight_reports_missing_cwd(self):
        adapter = {"actions": [{"name": "a", "steps": [{
            "kind": "start_process",
            "args": {"argv": ["/sbin/httpd"], "cwd": "/no/such/dir"}}]}]}
        warnings = self.exe.preflight(adapter)
        self.assertTrue(any("cwd does not exist" in w for w in warnings))

    def test_preflight_accepts_existing_cwd(self):
        adapter = {"actions": [{"name": "a", "steps": [{
            "kind": "start_process",
            "args": {"argv": ["/sbin/httpd"], "cwd": "/www"}}]}]}
        self.assertEqual(self.exe.preflight(adapter), [])


if __name__ == "__main__":
    unittest.main()

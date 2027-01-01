import signal
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import runtime_env


class TestRuntimeEnv(unittest.TestCase):
    def test_detect_cfmd_and_preload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "lib").mkdir()
            (root / "bin/cfmd").write_bytes(b"x")
            (root / "lib/libnvram_shim.so").write_bytes(b"x")
            reqs = runtime_env.detect_requirements(root)
            self.assertEqual([r["id"] for r in reqs], ["cfmd"])
            self.assertEqual(reqs[0]["wait_socket"], "/var/cfm_socket")
            self.assertEqual(reqs[0]["preload"], "/lib/libnvram_shim.so")

    def test_detect_no_cfmd(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(runtime_env.detect_requirements(tmp), [])

    def test_parse_ss_listener_pids(self):
        text = ('LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("httpd",pid=111,fd=4))\n'
                'LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("x",pid=222,fd=5))\n')
        self.assertEqual(runtime_env.parse_ss_listener_pids(text), [111, 222])

    def test_clear_only_kills_qemu_httpd(self):
        with mock.patch.object(runtime_env, "listener_pids", return_value=[111, 222]), \
                mock.patch.object(runtime_env, "_proc_cmdline",
                                 side_effect=lambda pid: {"111": "/qemu-mips-static /sbin/httpd -f x",
                                                          "222": "python -m nginx"}[str(pid)]), \
                mock.patch.object(runtime_env.os, "kill") as kill, \
                mock.patch.object(runtime_env.time, "sleep"):
            killed = runtime_env.clear_stale_qemu_httpd(80, log=lambda *a: None)
        self.assertEqual(killed, [111])
        called_pids = [c.args[0] for c in kill.call_args_list]
        self.assertIn(111, called_pids)
        self.assertNotIn(222, called_pids)
        self.assertIn(signal.SIGTERM, [c.args[1] for c in kill.call_args_list])

    def test_loopback_host_address_is_noop(self):
        with mock.patch.object(runtime_env, "_run") as run:
            self.assertFalse(runtime_env.ensure_host_address("127.0.0.1"))
            run.assert_not_called()

    def test_proc_mounts_noop_without_linux_root(self):
        with mock.patch.object(runtime_env, "_mount_capable", return_value=False), \
                mock.patch.object(runtime_env, "_run") as run:
            runtime_env.ensure_proc_mounts("/does/not/exist")
            self.assertEqual(runtime_env.release_proc_mounts("/does/not/exist"), [])
            run.assert_not_called()

    def test_runtime_dirs_created_for_empty_rootfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            created = runtime_env.ensure_runtime_dirs(root, log=lambda *a: None)
            self.assertIn("var/lock", created)
            self.assertIn("var/run", created)
            self.assertIn("var/run/ubus", created)
            self.assertTrue((root / "var/lock").is_dir())
            self.assertTrue((root / "var/run").is_dir())
            self.assertTrue((root / "var/run/ubus").is_dir())

    def test_device_mounts_noop_without_linux_root(self):
        with mock.patch.object(runtime_env, "_mount_capable", return_value=False), \
                mock.patch.object(runtime_env, "_run") as run:
            self.assertEqual(runtime_env.ensure_device_mounts(
                "/does/not/exist"), [])
            run.assert_not_called()

    def test_device_mounts_include_console_when_requested(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dev").mkdir()
            real_exists = Path.exists

            def fake_exists(self):
                if str(self).replace("\\", "/") == "/dev/console":
                    return True
                return real_exists(self)

            with mock.patch.object(runtime_env, "_mount_capable",
                                   return_value=True), \
                    mock.patch.object(runtime_env.os.path, "ismount",
                                      return_value=False), \
                    mock.patch.object(Path, "exists", fake_exists), \
                    mock.patch.object(runtime_env, "_run",
                                      return_value=mock.Mock(returncode=0)) as run:
                mounted = runtime_env.ensure_device_mounts(
                    root, devices=("console",), log=lambda *a: None)
            self.assertEqual(mounted, ["console"])
            self.assertTrue((root / "dev/console").is_file())
            self.assertEqual(run.call_args.args[0],
                             ["mount", "--bind", str(Path("/dev/console")),
                              str(root / "dev/console")])

    def test_release_device_mounts_unmounts_only_mounted_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dev").mkdir()
            (root / "dev/console").write_text("", encoding="utf-8")
            with mock.patch.object(runtime_env, "_mount_capable",
                                   return_value=True), \
                    mock.patch.object(runtime_env.shutil, "which",
                                      return_value="/bin/umount"), \
                    mock.patch.object(runtime_env.os.path, "ismount",
                                      side_effect=lambda p: Path(p).name == "console"), \
                    mock.patch.object(runtime_env, "_run",
                                      return_value=mock.Mock(returncode=0)) as run:
                released = runtime_env.release_device_mounts(
                    root, devices=("console",), log=lambda *a: None)
            self.assertEqual(released, ["console"])
            self.assertEqual(run.call_args.args[0][0:2],
                             ["umount", "-l"])

    def test_release_proc_mounts_unmounts_only_mounted_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "proc").mkdir()
            (root / "sys").mkdir()
            with mock.patch.object(runtime_env, "_mount_capable", return_value=True), \
                    mock.patch.object(runtime_env.shutil, "which",
                                      return_value="/bin/umount"), \
                    mock.patch.object(runtime_env.os.path, "ismount",
                                      side_effect=lambda p: Path(p).name == "proc"), \
                    mock.patch.object(runtime_env, "_run",
                                      return_value=mock.Mock(returncode=0)) as run:
                released = runtime_env.release_proc_mounts(
                    root, log=lambda *a: None)
        self.assertEqual(released, ["proc"])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0],
                         ["umount", "-l", str(root / "proc")])

    def test_ensure_proc_mounts_creates_missing_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(runtime_env, "_mount_capable",
                                   return_value=True), \
                    mock.patch.object(runtime_env.os.path, "ismount",
                                      return_value=False), \
                    mock.patch.object(runtime_env, "_run",
                                      return_value=mock.Mock(returncode=0)) as run:
                runtime_env.ensure_proc_mounts(root, log=lambda *a: None)
            self.assertTrue((root / "proc").is_dir())
            self.assertTrue((root / "sys").is_dir())
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args_list[0].args[0][0:4],
                             ["mount", "-t", "proc", "proc"])
            self.assertEqual(run.call_args_list[1].args[0][0:3],
                             ["mount", "--bind", "/sys"])

    def test_multicast_route_is_added_once(self):
        with mock.patch.object(runtime_env, "_run") as run:
            run.side_effect = [mock.Mock(stdout=""), mock.Mock(returncode=0)]
            self.assertTrue(runtime_env.ensure_multicast_route(
                "br0", log=lambda *a: None))
        self.assertEqual(run.call_args.args[0],
                         ["ip", "route", "replace", "224.0.0.0/4", "dev", "br0"])
        with mock.patch.object(runtime_env, "_run",
                               return_value=mock.Mock(
                                   stdout="224.0.0.0/4 dev br0 scope link\n")) as run2:
            self.assertFalse(runtime_env.ensure_multicast_route(
                "br0", log=lambda *a: None))
        self.assertEqual(run2.call_count, 1)

    def test_qemu_env_adds_nvram_preload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lib").mkdir()
            (root / "lib/libnvram_shim.so").write_bytes(b"x")
            env = runtime_env.qemu_env(root, {})
            self.assertEqual(env["QEMU_SET_ENV"], "LD_PRELOAD=/lib/libnvram_shim.so")


if __name__ == "__main__":
    unittest.main()

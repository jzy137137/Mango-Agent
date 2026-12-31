import os
import json
import http.server
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic.adapter_executor import (
    AdapterExecutor, AdapterStepError, evaluate_acceptance, main as executor_main,
    resolve_in_rootfs,
)


class TestAdapterExecutor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "etc").mkdir()
        (self.root / "etc/source").write_text("SRC", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_chroot_style_absolute_symlink_stays_in_rootfs(self):
        try:
            os.symlink("/tmp/var", self.root / "var")
        except OSError:
            self.skipTest("symlink privilege unavailable on this Windows host")
        resolved = resolve_in_rootfs(self.root, "/var/run")
        self.assertEqual(resolved, self.root / "tmp/var/run")
        self.assertTrue(str(resolved).startswith(str(self.root)))
        with self.assertRaises(AdapterStepError):
            resolve_in_rootfs(self.root, "../../outside")

    def test_executor_runs_minimal_file_steps(self):
        adapter = {"actions": [{"name": "a", "steps": [
            {"kind": "mkdir", "args": {"path": "/var/run"}},
            {"kind": "copy_file", "args": {"src": "/etc/source", "dst": "/etc/copy"}},
            {"kind": "write_text", "args": {"path": "/etc/text", "text": "hello"}},
        ]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "executed")
        self.assertTrue((self.root / "var/run").is_dir())
        self.assertEqual((self.root / "etc/copy").read_text(), "SRC")
        self.assertEqual((self.root / "etc/text").read_text(), "hello")

    def test_write_nvram_defaults_step_uses_defaults_and_fails_closed(self):
        (self.root / "webroot_ro").mkdir()
        (self.root / "webroot_ro/nvram_default.cfg").write_text(
            "lan_ifname=br0\n", encoding="utf-8")
        adapter = {"actions": [{"name": "nvram", "steps": [
            {"kind": "write_nvram_defaults", "args": {"path": "/dev/nvram"}},
        ]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "executed")
        text = (self.root / "dev/nvram").read_text(encoding="utf-8")
        self.assertIn("lan_ifname=br0", text)
        self.assertIn("et0macaddr=00:11:22:33:44:55", text)

        (self.root / "webroot_ro/nvram_default.cfg").unlink()
        (self.root / "dev/nvram").unlink()
        failed = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(failed["status"], "step_failed")
        self.assertFalse((self.root / "dev/nvram").exists())

    def test_run_attaches_runtime_process_snapshot(self):
        sentinel = {"schema": "mango-runtime-snapshot/1",
                    "supported": True, "processes": [], "listeners": []}
        good = {"actions": [{"name": "a", "steps": [
            {"kind": "mkdir", "args": {"path": "/var/run"}}]}]}
        bad = {"actions": [{"name": "a", "steps": [
            {"kind": "unsupported-kind", "args": {}}]}]}
        with patch("mango.dynamic.init_runtime.scan_process_tree",
                   return_value=sentinel) as scan:
            ok = AdapterExecutor(self.root).run(good)
            failed = AdapterExecutor(self.root).run(bad)
        self.assertEqual(ok["runtime"], sentinel)
        self.assertEqual(failed["runtime"], sentinel)
        self.assertEqual(scan.call_count, 2)

    def test_unsupported_step_is_recorded_as_failure(self):
        adapter = {"actions": [{"name": "a", "steps": [
            {"kind": "destroy_world", "args": {}}]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "step_failed")
        self.assertIn("unsupported step kind", result["history"][0]["error"])

    def test_wait_port_honors_args_timeout(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        def late_listener():
            time.sleep(0.5)
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                s.listen(1)
                time.sleep(1.0)
            finally:
                s.close()

        threading.Thread(target=late_listener, daemon=True).start()
        exe = AdapterExecutor(self.root, timeout=0.2)
        res = exe.step_wait_port({"port": port, "host": "127.0.0.1", "timeout": 3})
        self.assertTrue(res["ok"], res)

    def test_copy_tree_merges_recursively(self):
        src = self.root / "etc_ro"
        (src / "conf").mkdir(parents=True)
        (src / "a.conf").write_text("a", encoding="utf-8")
        (src / "conf/b.conf").write_text("b", encoding="utf-8")
        dst = self.root / "var/etc"
        dst.mkdir(parents=True)
        (dst / "keep.conf").write_text("keep", encoding="utf-8")
        adapter = {"actions": [{"name": "a", "steps": [
            {"kind": "copy_tree",
             "args": {"src": "/etc_ro", "dst": "/var/etc"}}]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "executed")
        self.assertEqual((dst / "a.conf").read_text(encoding="utf-8"), "a")
        self.assertEqual((dst / "conf/b.conf").read_text(encoding="utf-8"), "b")
        self.assertEqual((dst / "keep.conf").read_text(encoding="utf-8"), "keep")

    def test_preflight_catches_missing_copy_tree_source(self):
        warnings = AdapterExecutor(self.root).preflight({"actions": [{"steps": [
            {"kind": "copy_tree", "args": {"src": "/missing", "dst": "/tmp"}}]}]})
        self.assertTrue(any("copy_tree source does not exist" in w for w in warnings))

    def test_patch_file_replaces_bytes_at_offset(self):
        target = self.root / "binfile"
        target.write_bytes(b"0123456789")
        adapter = {"actions": [{"steps": [
            {"kind": "patch_file",
             "args": {"path": "/binfile", "offset": 2, "hex": "4142"}}]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "executed")
        self.assertEqual(target.read_bytes(), b"01AB456789")
        again = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(again["status"], "executed")
        self.assertTrue(again["history"][0]["result"].get("noop"))

    def test_get_with_empty_body_has_no_content_length(self):
        seen = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen["headers"] = {k.lower(): v for k, v in self.headers.items()}
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = AdapterExecutor(self.root).step_http_request({
                "method": "GET", "path": "/", "body": "", "auth": "none",
                "host": "127.0.0.1", "port": server.server_address[1],
            })
            self.assertEqual(result["status"], 200)
            self.assertNotIn("content-length", seen["headers"])
        finally:
            server.shutdown()
            server.server_close()

    def test_http_session_cookies_are_exported_for_probes(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(200)
                self.send_header("Set-Cookie", "password=session-value; path=/")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            adapter = {"actions": [{"name": "login", "steps": [
                {"kind": "http_request", "args": {
                    "method": "POST", "path": "/login", "host": "127.0.0.1",
                    "port": server.server_address[1], "body": "user=admin",
                }}]}]}
            result = AdapterExecutor(self.root).run(adapter)
            self.assertEqual(result["status"], "executed")
            self.assertEqual(result["cookies"],
                             {"password": "session-value"})
        finally:
            server.shutdown()
            server.server_close()

    def test_copy_host_file(self):
        host = self.root.parent / "host_qemu_fake"
        host.write_bytes(b"QEMU")
        try:
            adapter = {"actions": [{"name": "a", "steps": [
                {"kind": "copy_host_file",
                 "args": {"src": str(host), "dst": "/qemu-arm-static"}}]}]}
            result = AdapterExecutor(self.root).run(adapter)
            self.assertEqual(result["status"], "executed")
            self.assertEqual((self.root / "qemu-arm-static").read_bytes(), b"QEMU")
        finally:
            host.unlink(missing_ok=True)

    def test_start_process_without_qemu_fails_cleanly(self):
        adapter = {"actions": [{"name": "start", "steps": [
            {"kind": "start_process", "args": {"argv": ["/usr/sbin/tr069"]}}]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "step_failed")
        self.assertIn("qemu-*-static missing", result["history"][0]["error"])

    def test_qemu_arch_is_auto_detected(self):
        (self.root / "qemu-mips-static").write_text("fake", encoding="utf-8")
        args = AdapterExecutor(self.root)._qemu_args(["/bin/true"])
        self.assertEqual(args[:3], ["chroot", str(self.root), "/qemu-mips-static"])

    def test_mkdir_replaces_zero_byte_placeholder_file(self):
        (self.root / "var").write_text("", encoding="utf-8")
        adapter = {"actions": [{"name": "a", "steps": [
            {"kind": "mkdir", "args": {"path": "/var/run"}}]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "executed")
        self.assertTrue((self.root / "var/run").is_dir())
        self.assertEqual(result["history"][0]["result"]["removed_empty_files"],
                         ["var"])

    def test_formal_acceptance_checks(self):
        hist = [{"step": {"kind": "http_request"},
                 "result": {"status": 200, "body": "window.location='index.asp'"}}]
        passing = {"acceptance": [
            {"kind": "http_body_contains", "text": "index.asp"},
            {"kind": "http_status", "status": 200},
        ]}
        self.assertTrue(evaluate_acceptance(passing, hist)["passed"])
        failing = {"acceptance": [
            {"kind": "http_body_contains", "text": "password_ok"}]}
        self.assertFalse(evaluate_acceptance(failing, hist)["passed"])
        self.assertFalse(evaluate_acceptance({"acceptance": []}, hist)["present"])

    def test_last_http_acceptance_rejects_old_response_and_login_redirect(self):
        hist = [
            {"step": {"kind": "http_request"},
             "result": {"status": 200, "body": "login page"}},
            {"step": {"kind": "http_request"},
             "result": {"status": 500, "body": "error"}},
        ]
        last_status = {"acceptance": [
            {"kind": "http_last_status", "status": 200}]}
        self.assertFalse(evaluate_acceptance(last_status, hist)["passed"])

        hist2 = [
            {"step": {"kind": "http_request"},
             "result": {"status": 200, "body": "login page"}},
            {"step": {"kind": "http_request"},
             "result": {"status": 200,
                        "body": "document.location.href = 'login.asp'"}},
        ]
        guard = {"acceptance": [
            {"kind": "http_last_status", "status": 200},
            {"kind": "http_last_body_not_contains", "text": "login.asp"},
        ]}
        self.assertFalse(evaluate_acceptance(guard, hist2)["passed"])
        hist2[-1]["result"]["body"] = "welcome to index.asp"
        self.assertTrue(evaluate_acceptance(guard, hist2)["passed"])

    def test_cli_refuses_mutating_adapter_without_snapshot(self):
        adapter = {"name": "x", "goal": "g", "probe": [{"name": "p"}],
                   "actions": [{"name": "a", "steps": [
                       {"kind": "write_text",
                        "args": {"path": "/tmp/x", "text": "x"}}]}]}
        apath = Path(self.tmp.name).parent / "adapter_policy_test.json"
        rpath = Path(self.tmp.name).parent / "adapter_policy_result.json"
        apath.write_text(json.dumps(adapter), encoding="utf-8")
        try:
            rc = executor_main(["--rootfs", str(self.root), "--adapter",
                                str(apath), "--result", str(rpath)])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(rpath.read_text())["status"],
                             "policy_blocked")
        finally:
            apath.unlink(missing_ok=True)
            rpath.unlink(missing_ok=True)

    def test_preflight_catches_missing_copy_source_and_executable(self):
        adapter = {"actions": [{"name": "a", "steps": [
            {"kind": "copy_file",
             "args": {"src": "/etc/missing.conf", "dst": "/tmp/x"}},
            {"kind": "start_process", "args": {"argv": ["/usr/sbin/nope"]}},
        ]}]}
        warnings = AdapterExecutor(self.root).preflight(adapter)
        text = "\n".join(warnings)
        self.assertIn("copy_file source does not exist", text)
        self.assertIn("executable does not exist", text)

    def test_symlink_glob(self):
        try:
            os.symlink("x", self.root / "linkprobe")
        except OSError:
            self.skipTest("symlink privilege unavailable")
        (self.root / "lib").mkdir()
        (self.root / "lib/libjnap_a.so").write_text("a", encoding="utf-8")
        (self.root / "lib/libjnap_b.so").write_text("b", encoding="utf-8")
        adapter = {"actions": [{"name": "a", "steps": [
            {"kind": "symlink_glob",
             "args": {"glob": "/lib/libjnap_*.so", "dest_dir": "/usr/sbin/tr069"}}]}]}
        result = AdapterExecutor(self.root).run(adapter)
        self.assertEqual(result["status"], "executed")
        self.assertEqual(result["history"][0]["result"]["matched"], 2)
        self.assertTrue((self.root / "usr/sbin/tr069/libjnap_a.so").is_symlink())


if __name__ == "__main__":
    unittest.main()

import json
import unittest

from mango.dynamic.deepseek_analyst import compact_result
from mango.dynamic.runtime_blockers import extract_runtime_blockers


def _kinds(blockers):
    return {(b["kind"], b["resource"]) for b in blockers}


class TestRuntimeBlockers(unittest.TestCase):
    def test_missing_path_from_stderr(self):
        r = {"status": "step_failed", "failed_action": "bootstrap",
             "history": [{"action": "bootstrap", "step": {"kind": "chroot_exec",
                                                          "args": {}},
                          "result": {"ok": False,
                                     "stderr": "/dev/nvram: No such file or directory\n"}}]}
        self.assertIn(("missing_path", "/dev/nvram"), _kinds(extract_runtime_blockers(r)))

    def test_wait_port_timeout(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "wait_port", "args": {"host": "127.0.0.1", "port": 80}},
             "result": {"ok": False, "error": "port timed out"}}]}
        self.assertIn(("waiting_port", "tcp:127.0.0.1:80"),
                      _kinds(extract_runtime_blockers(r)))

    def test_timeout_expired_blocked_process(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "chroot_exec", "args": {"argv": ["/sbin/httpd"]}},
             "error": "TimeoutExpired: Command timed out after 10 seconds"}]}
        self.assertIn(("blocked_process", "/sbin/httpd"),
                      _kinds(extract_runtime_blockers(r)))

    def test_executable_missing_from_warnings(self):
        r = {"status": "preflight_failed", "warnings": [
            "action[2] start_httpd step[0]: executable does not exist: /usr/sbin/httpd"]}
        self.assertIn(("executable_missing", "/usr/sbin/httpd"),
                      _kinds(extract_runtime_blockers(r)))

    def test_port_in_use_and_path_type_conflict(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "wait_port", "args": {"port": 80}},
             "result": {"ok": False, "error": "Address already in use"}}]}
        kinds = _kinds(extract_runtime_blockers(r))
        self.assertIn(("port_in_use", "port:80"), kinds)
        r2 = {"status": "step_failed", "history": [
            {"step": {"kind": "chroot_exec", "args": {}},
             "result": {"stderr": "/var/run/httpd.pid: Not a directory"}}]}
        self.assertIn(("path_type_conflict", "/var/run/httpd.pid"),
                      _kinds(extract_runtime_blockers(r2)))

    def test_qemu_arch_and_quoted_loader_blockers(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "start_process",
                      "args": {"argv": ["/bin/httpd"]}},
             "result": {"ok": False,
                        "stderr": "qemu-mips-static: /bin/httpd: "
                                  "Invalid ELF image for this architecture\n"}}]}
        self.assertIn(("qemu_arch_mismatch", "qemu-mips-static"),
                      _kinds(extract_runtime_blockers(r)))
        r2 = {"status": "step_failed", "history": [
            {"step": {"kind": "start_process",
                      "args": {"argv": ["/bin/httpd"]}},
             "result": {"ok": False,
                        "stderr": "qemu-mipsel-static: Could not open "
                                  "'/lib/ld-uClibc.so.0': No such file or "
                                  "directory\n"}}]}
        kinds = _kinds(extract_runtime_blockers(r2))
        self.assertIn(("missing_loader", "/lib/ld-uClibc.so.0"), kinds)
        self.assertIn(("missing_path", "/lib/ld-uClibc.so.0"), kinds)

    def test_mtd_nvram_cfmd_blockers(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "start_process",
                      "args": {"argv": ["/bin/httpd"]}},
             "result": {"ok": False, "stderr": (
                 "Unable to open device (/dev/mtdblock/1) to read !\n"
                 "/dev/nvram: No such file or directory\n"
                 "/var/cfm_socket: No such file or directory\n")}}]}
        kinds = _kinds(extract_runtime_blockers(r))
        self.assertIn(("missing_mtd_device", "/dev/mtdblock/1"), kinds)
        self.assertIn(("missing_nvram_device", "/dev/nvram"), kinds)
        self.assertIn(("missing_cfmd_socket", "/var/cfm_socket"), kinds)

    def test_empty_output_step_failure_still_produces_blocker(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "start_process",
                      "args": {"argv": ["/usr/bin/httpd"]}},
             "result": {"ok": False, "returncode": 255, "output": ""}}]}
        kinds = _kinds(extract_runtime_blockers(r))
        self.assertIn(("unclassified", "start_process"), kinds)

    def test_compact_result_contains_blockers(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "wait_port", "args": {"port": 80}},
             "result": {"ok": False, "error": "port timed out"}}]}
        c = compact_result(r)
        self.assertEqual(c["blockers"][0]["kind"], "waiting_port")
        self.assertIn("blockers", json.dumps(c))

    def test_observed_process_blocker_is_preferred_over_generic_noise(self):
        r = {
            "status": "step_failed",
            "history": [{"step": {"kind": "wait_port", "args": {"port": 80}},
                         "result": {"ok": False, "error": "port timed out"}}],
            "runtime": {
                "schema": "mango-runtime-snapshot/1",
                "blockers": [{
                    "kind": "unreaped_zombie",
                    "resource": "pid:123",
                    "evidence": "httpd state=Z ppid=1 wchan=do_exit",
                }],
            },
        }
        blockers = extract_runtime_blockers(r)
        self.assertEqual(blockers[0]["kind"], "unreaped_zombie")
        self.assertEqual(blockers[0]["resource"], "pid:123")
        self.assertIn(("waiting_port", "tcp:127.0.0.1:80"), _kinds(blockers))


if __name__ == "__main__":
    unittest.main()

import unittest

from mango.dynamic.analyst_roles import diagnose_fault
from mango.dynamic.deepseek_analyst import compact_result


class TestAnalystRoles(unittest.TestCase):
    def test_missing_path_routes_to_file_expert(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "chroot_exec", "args": {}},
             "result": {"stderr": "/var/run/httpd.pid: No such file or directory"}}]}
        d = diagnose_fault(r)
        self.assertEqual(d["specialist"], "FileExpert")
        self.assertIn("missing_path", d["fault_types"])
        self.assertIn("missing files", d["guidance"])

    def test_missing_nvram_routes_to_environment_expert(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "chroot_exec", "args": {}},
             "result": {"stderr": "/dev/nvram: No such file or directory"}}]}
        d = diagnose_fault(r)
        self.assertEqual(d["specialist"], "EnvironmentExpert")
        self.assertIn("missing_nvram_device", d["fault_types"])
        self.assertIn("mtd/nvram", d["guidance"])

    def test_qemu_arch_mismatch_routes_to_environment_expert(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "start_process", "args": {"argv": ["/bin/httpd"]}},
             "result": {"ok": False,
                        "stderr": "qemu-mips-static: /bin/httpd: Invalid ELF "
                                  "image for this architecture"}}]}
        d = diagnose_fault(r)
        self.assertEqual(d["specialist"], "EnvironmentExpert")
        self.assertIn("qemu_arch_mismatch", d["fault_types"])

    def test_waiting_port_routes_to_network_expert(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "wait_port", "args": {"port": 80}},
             "result": {"ok": False, "error": "port timed out"}}]}
        self.assertEqual(diagnose_fault(r)["specialist"], "NetworkExpert")

    def test_timeout_routes_to_process_expert(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "chroot_exec", "args": {"argv": ["/sbin/httpd"]}},
             "error": "TimeoutExpired: timed out"}]}
        d = diagnose_fault(r)
        self.assertEqual(d["specialist"], "ProcessExpert")
        self.assertEqual(d["blockers"][0]["kind"], "blocked_process")
        self.assertIn("daemon", d["guidance"])

    def test_invalid_input_routes_to_request_schema_expert(self):
        r = {"status": "step_failed",
             "history": [{"result": {"stderr": "_ErrorInvalidInput: Invalid string member value"}}]}
        self.assertEqual(diagnose_fault(r)["specialist"], "RequestSchemaExpert")

    def test_signature_stable_and_compact_result_has_diagnosis(self):
        r = {"status": "step_failed", "history": [
            {"step": {"kind": "wait_port", "args": {"port": 80}},
             "result": {"ok": False, "error": "port timed out"}}]}
        self.assertEqual(diagnose_fault(r)["signature"],
                         diagnose_fault(r)["signature"])
        self.assertIn("diagnosis", compact_result(r))


if __name__ == "__main__":
    unittest.main()

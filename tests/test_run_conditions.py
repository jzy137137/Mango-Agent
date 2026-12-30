import copy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mango.dynamic import run_conditions


class TestRunConditions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.binary = self.root / "rootfs" / "usr" / "bin" / "httpd"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"ELF-fake-httpd")
        self.adapter = {
            "actions": [{
                "name": "start",
                "steps": [{"kind": "start_process",
                           "args": {"argv": ["/usr/bin/httpd"]}}],
            }],
        }
        self.pre = [{"kind": "http_request",
                     "args": {"method": "POST", "path": "/login.cgi"}}]
        self.pipeline = {
            "hints": 0, "hints_source": None,
            "support_profile_used": False, "runtime_profiles_used": 0,
            "profile_assisted": False, "auto_hints_used": False,
            "init_runtime_probe_enabled": False,
            "runtime_assisted": False,
        }
        self.qemu = ["QEMU emulator version 8.2.0"]

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, **overrides):
        values = dict(
            rootfs=str(self.root / "rootfs"), binary=str(self.binary),
            arch="mips", host="127.0.0.1", port=80, adapter=self.adapter,
            dynamic_support_profile_enabled=False,
            dynamic_profiles_used=[], coverage_feedback=True,
            auto_endpoint=True, auth_pre_requests=self.pre, timeout=4.0,
            max_payloads=6, qemu_versions=self.qemu)
        values.update(overrides)
        return run_conditions.with_pipeline(
            run_conditions.build_conditions(**values), self.pipeline)

    def test_same_verified_ignores_local_paths_but_keeps_conditions(self):
        first = self.build()
        other = self.root / "other-rootfs" / "httpd"
        other.parent.mkdir(parents=True)
        other.write_bytes(self.binary.read_bytes())
        second = self.build(binary=str(other),
                            rootfs=str(self.root / "other-rootfs"))
        self.assertEqual(first["missing"], [])
        self.assertEqual(first["digest"], second["digest"])
        compared = run_conditions.compare_conditions(first, second)
        self.assertEqual(compared["status"], run_conditions.SAME_VERIFIED)
        self.assertTrue(compared["same"])

    def test_support_profile_difference_is_not_same_verified(self):
        strict = self.build()
        assisted = self.build(
            dynamic_support_profile_enabled=True,
            dynamic_profiles_used=["fake-httpd"])
        compared = run_conditions.compare_conditions(strict, assisted)
        self.assertEqual(compared["status"],
                         run_conditions.CONDITIONS_DIFFER)
        self.assertIn("dynamic.support_profile_enabled",
                      compared["differences"])
        self.assertIn("dynamic.profiles_used", compared["differences"])
        self.assertNotEqual(strict["digest"], assisted["digest"])

    def test_missing_qemu_version_is_unknown_conditions(self):
        complete = self.build()
        unknown = self.build(qemu_versions=[])
        self.assertIn("runtime.qemu_versions", unknown["missing"])
        compared = run_conditions.compare_conditions(complete, unknown)
        self.assertEqual(compared["status"],
                         run_conditions.UNKNOWN_CONDITIONS)
        self.assertFalse(compared["same"])

    def test_pipeline_hints_and_discovery_flags_change_digest(self):
        base = self.build()
        hinted = run_conditions.with_pipeline(base, {
            **self.pipeline, "hints": 2, "hints_source": "evidence.json",
            "support_profile_used": True, "runtime_profiles_used": 1,
            "profile_assisted": True,
            "init_runtime_probe_enabled": False,
        })
        self.assertEqual(hinted["canonical"]["inputs"]["hints_used"], True)
        self.assertEqual(hinted["canonical"]["inputs"]["hints_source"],
                         "evidence.json")
        self.assertNotEqual(base["digest"], hinted["digest"])
        compared = run_conditions.compare_conditions(base, hinted)
        self.assertEqual(compared["status"],
                         run_conditions.CONDITIONS_DIFFER)
        self.assertIn("inputs.hints_used", compared["differences"])
        self.assertIn("inputs.profile_assisted", compared["differences"])

    def test_legacy_result_is_honestly_unknown_not_equal(self):
        current = self.build()
        legacy = run_conditions.from_result({
            "stage": "dynamic_done", "auto_endpoint": True,
            "dynamic_support_profile_enabled": False,
            "dynamic_profiles_used": [],
            "coverage_feedback": {"enabled": True},
            "pipeline": {
                "hints": 0, "hints_source": None,
                "support_profile_used": False, "runtime_profiles_used": 0,
                "profile_assisted": False,
                "init_runtime_probe_enabled": False,
            },
        })
        self.assertIn("runtime.qemu_versions", legacy["missing"])
        compared = run_conditions.compare_conditions(current, legacy)
        self.assertEqual(compared["status"],
                         run_conditions.UNKNOWN_CONDITIONS)
        self.assertIn("binary_sha256", compared["missing_fields"])

    def test_service_identity_gate_changes_conditions_digest(self):
        base = self.build()
        gated = self.build(service_identity_gate=True,
                           service_identity_record=True)
        self.assertNotEqual(base["digest"], gated["digest"])
        compared = run_conditions.compare_conditions(base, gated)
        self.assertEqual(compared["status"],
                         run_conditions.CONDITIONS_DIFFER)
        self.assertIn("dynamic.service_identity_gate",
                      compared["differences"])
        self.assertIn("dynamic.service_identity_record",
                      compared["differences"])

    def test_runtime_assistance_changes_conditions_digest(self):
        base = self.build()
        assisted = run_conditions.with_pipeline(base, {
            **self.pipeline, "runtime_assisted": True,
        })
        self.assertNotEqual(base["digest"], assisted["digest"])
        compared = run_conditions.compare_conditions(base, assisted)
        self.assertEqual(compared["status"], run_conditions.CONDITIONS_DIFFER)
        self.assertIn("inputs.runtime_assisted", compared["differences"])

    def test_init_probe_settings_change_conditions_digest(self):
        base = self.build()
        changed = self.build(init_probe={
            "settle": 0.25,
            "max_commands": 3,
            "wait_timeout": 7.0,
        })
        self.assertEqual(base["canonical"]["init_probe"], {
            "timeout": 8.0,
            "settle": 2.0,
            "max_commands": 8,
            "wait_timeout": 20.0,
        })
        self.assertNotEqual(base["digest"], changed["digest"])
        compared = run_conditions.compare_conditions(base, changed)
        self.assertEqual(compared["status"],
                         run_conditions.CONDITIONS_DIFFER)
        self.assertIn("init_probe.settle", compared["differences"])
        self.assertIn("init_probe.max_commands", compared["differences"])
        self.assertIn("init_probe.wait_timeout", compared["differences"])

    def test_missing_init_probe_setting_is_unknown_conditions(self):
        missing = self.build(init_probe={"settle": None})
        self.assertIn("init_probe.settle", missing["missing"])
        compared = run_conditions.compare_conditions(missing, self.build())
        self.assertEqual(compared["status"],
                         run_conditions.UNKNOWN_CONDITIONS)

    def test_capture_log_setting_changes_conditions_digest(self):
        base = self.build()
        captured = self.build(capture_log="/tmp/httpd-service.log")
        self.assertFalse(
            base["canonical"]["dynamic"]["capture_log_enabled"])
        self.assertIsNone(base["canonical"]["dynamic"]["capture_log_path"])
        self.assertTrue(
            captured["canonical"]["dynamic"]["capture_log_enabled"])
        self.assertEqual(
            captured["canonical"]["dynamic"]["capture_log_path"],
            "/tmp/httpd-service.log")
        self.assertNotEqual(base["digest"], captured["digest"])
        compared = run_conditions.compare_conditions(base, captured)
        self.assertEqual(compared["status"],
                         run_conditions.CONDITIONS_DIFFER)
        self.assertIn("dynamic.capture_log_enabled",
                      compared["differences"])
        self.assertIn("dynamic.capture_log_path",
                      compared["differences"])

    def test_missing_or_pathless_capture_log_is_unknown_conditions(self):
        missing = copy.deepcopy(self.build())
        for key in ("capture_log_enabled", "capture_log_path"):
            missing["canonical"]["dynamic"].pop(key)
        compared = run_conditions.compare_conditions(self.build(), missing)
        self.assertIn("dynamic.capture_log_enabled",
                      compared["missing_fields"])
        self.assertEqual(compared["status"],
                         run_conditions.UNKNOWN_CONDITIONS)

        pathless = copy.deepcopy(self.build(capture_log="/tmp/httpd.log"))
        pathless["canonical"]["dynamic"]["capture_log_path"] = None
        compared = run_conditions.compare_conditions(
            self.build(capture_log="/tmp/httpd.log"), pathless)
        self.assertIn("dynamic.capture_log_path",
                      compared["missing_fields"])
        self.assertEqual(compared["status"],
                         run_conditions.UNKNOWN_CONDITIONS)

    def test_detects_qemu_installed_at_rootfs_root(self):
        rootfs = self.root / "rootfs"
        qemu = rootfs / "qemu-arm-static"
        qemu.write_bytes(b"fake qemu")
        with patch.object(run_conditions.shutil, "which", return_value=None), \
                patch.object(run_conditions.subprocess, "run",
                             return_value=SimpleNamespace(
                                 stdout="QEMU emulator version 8.2.0\n",
                                 stderr="", returncode=0)):
            versions = run_conditions._qemu_versions(
                "armel", str(rootfs))
        self.assertEqual(versions, ["QEMU emulator version 8.2.0"])


if __name__ == "__main__":
    unittest.main()

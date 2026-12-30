import tempfile
import unittest
from pathlib import Path

from mango.dynamic.init_runtime_blockers import (
    deterministic_init_steps, extract_init_runtime_blockers,
    suggest_init_interventions, summarize_init_blockers,
)


class TestInitRuntimeBlockers(unittest.TestCase):
    def test_wait_timeout_and_process_blocker_are_classified(self):
        result = {
            "wait": {
                "requested": True, "satisfied": False,
                "elapsed_s": 3.0, "polls": 6,
                "conditions": [{"kind": "port", "port": 80,
                                "host": "192.168.0.1",
                                "satisfied": False}],
            },
            "final_runtime": {
                "blockers": [{"kind": "io_wait", "resource": "pid:123",
                              "evidence": "httpd state=D"}],
            },
            "steps": [],
        }
        blockers = extract_init_runtime_blockers(result)
        kinds = {item["kind"] for item in blockers}
        self.assertIn("wait_timeout", kinds)
        self.assertIn("io_wait", kinds)
        wait = next(item for item in blockers if item["kind"] == "wait_timeout")
        self.assertEqual(wait["resource"], "tcp:192.168.0.1:80")
        self.assertEqual(wait["layer"], "runtime")
        process = next(item for item in blockers if item["kind"] == "io_wait")
        self.assertEqual(process["roadblock"],
                         "blocking_wait_or_premature_exit")
        self.assertTrue(process["source"])

    def test_m32_kernel_errors_become_tier_b_escalation(self):
        log = (
            "no such file or directory: /sys/kernel/debug/hnat/hnat_entry\n"
            "Failed to connetct to generic netlink\n"
            "ioctl: Function not implemented\n"
            "WARNING:  Could not open /proc/net/vlan/config.  Maybe you need "
            "to load the 8021q module\n"
            "ERROR: trying to add VLAN #1 to IF -:eth0:-  error: Function "
            "not implemented\n"
            "ifconfig: SIOCSIFHWADDR: No such device\n"
            "interface eth0.1 does not exist!\n"
            "depmod: ERROR: could not open directory "
            "/lib/modules/5.15.0-198-generic: No such file or directory\n"
        )
        result = {"steps": [{
            "argv": ["/bin/sh", "/usr/etc/rcS"],
            "direct_process": {"log_tail": log},
        }], "final_runtime": {"blockers": []}}
        blockers = extract_init_runtime_blockers(result)
        by_kind = {}
        for item in blockers:
            by_kind.setdefault(item["kind"], []).append(item)
        self.assertEqual(by_kind["missing_kernel_debugfs_path"][0]["resource"],
                         "/sys/kernel/debug/hnat/hnat_entry")
        self.assertEqual(by_kind["missing_kernel_debugfs_path"][0]["tier_hint"],
                         "B")
        self.assertEqual(by_kind["generic_netlink_unavailable"][0]["tier_hint"],
                         "B")
        self.assertEqual(by_kind["syscall_not_implemented"][0]["tier_hint"],
                         "B")
        self.assertEqual(by_kind["missing_kernel_module"][0]["resource"],
                         "8021q")
        self.assertEqual(by_kind["missing_network_device"][0]["resource"],
                         "eth0.1")
        self.assertEqual(by_kind["missing_kernel_modules"][0]["tier_hint"], "B")
        summary = summarize_init_blockers(blockers)
        self.assertGreaterEqual(summary["requires_tier_b"], 4)
        actions = suggest_init_interventions(blockers)
        self.assertEqual(actions[-1]["action"], "escalate_tier_b")
        self.assertTrue(actions[-1]["blockers"])
        network = next(action for action in actions
                       if action.get("intervention_id")
                       == "GH-08-network-interface")
        self.assertIn("caveat", network)

    def test_user_space_missing_file_maps_to_catalog_candidate(self):
        log = "/var/run/foo: No such file or directory\n"
        result = {"steps": [{
            "argv": ["/bin/httpd"],
            "direct_process": {"log_tail": log, "returncode": 1},
        }], "final_runtime": {"blockers": []}}
        blockers = extract_init_runtime_blockers(result)
        item = next(item for item in blockers
                    if item["kind"] == "missing_path"
                    and item["resource"] == "/var/run/foo")
        self.assertEqual(item["layer"], "user_space")
        self.assertEqual(item["roadblock"], "missing_file")
        actions = suggest_init_interventions(blockers)
        self.assertTrue(any(
            action.get("action") == "consider_intervention"
            and action.get("intervention_id") == "GH-02-missing-file"
            for action in actions))

    def test_process_only_blocker_is_kept(self):
        result = {"final_runtime": {"blockers": [{
            "kind": "unreaped_zombie", "resource": "pid:42",
            "evidence": "httpd state=Z",
        }]}}
        blockers = extract_init_runtime_blockers(result)
        self.assertEqual(len(blockers), 1)
        self.assertEqual(blockers[0]["source"], "process")
        self.assertEqual(blockers[0]["layer"], "runtime")

    def test_deterministic_steps_only_cover_safe_device_placeholders(self):
        blockers = [
            {"kind": "missing_path", "resource": "/var/run/foo",
             "roadblock": "missing_file"},
            {"kind": "missing_path", "resource": "/dev/mtd3",
             "roadblock": "device_file_missing"},
            {"kind": "missing_path", "resource": "/dev/mf_dev",
             "roadblock": "device_file_missing"},
            {"kind": "missing_path", "resource": "/dev/null",
             "roadblock": "device_file_missing"},
        ]
        steps = deterministic_init_steps(
            blockers, {"actions": [{"name": "start", "steps": []}]})
        self.assertEqual(steps, [{
            "kind": "write_text",
            "args": {"path": "/dev/mtd3", "text": ""},
        }])
        existing = {"actions": [{"name": "start", "steps": [
            {"kind": "write_text",
             "args": {"path": "/dev/mtd3", "text": ""}}]}]}
        self.assertEqual(deterministic_init_steps(blockers, existing), [
            {"kind": "write_text",
             "args": {"path": "/dev/mf_dev", "text": ""}}])

    def test_missing_loader_resolves_symlink_to_rootfs_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "opt/lib").mkdir(parents=True)
            (root / "opt/lib/ld-uClibc.so.0").write_bytes(b"ELF")
            blockers = [{
                "kind": "missing_loader",
                "resource": "/lib/ld-uClibc.so.0",
                "roadblock": "missing_library",
            }]
            steps = deterministic_init_steps(
                blockers, {"actions": []}, rootfs=root)
            self.assertEqual(steps, [{
                "kind": "symlink",
                "args": {"link": "/lib/ld-uClibc.so.0",
                         "target": "/opt/lib/ld-uClibc.so.0"},
            }])
            existing = {"actions": [{"name": "start", "steps": [steps[0]]}]}
            self.assertEqual(deterministic_init_steps(
                blockers, existing, rootfs=root), [])


if __name__ == "__main__":
    unittest.main()

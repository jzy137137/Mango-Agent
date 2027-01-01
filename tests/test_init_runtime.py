import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import init_runtime


def _write(root, rel, data):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    path.write_bytes(data)
    return path


def _proc_stat(pid, comm, state="S", ppid=1, threads=3, start_ticks=12345):
    fields = [
        state, str(ppid), str(pid), str(pid), "0", "-1", "4194304",
        "100", "0", "0", "0", "1", "2", "0", "0", "20", "0",
        str(threads), "0", str(start_ticks), "1000000", "500", "0",
    ]
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


class TestInitPlan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "rootfs"
        (self.root / "bin").mkdir(parents=True)
        (self.root / "bin" / "sh").write_bytes(b"elf")

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_inittab_preserves_commands_with_colons(self):
        entries = init_runtime.parse_inittab(
            "# comment\n"
            "si::sysinit:/usr/etc/rcS\n"
            "::sysinit:/etc/init.d/rcS S boot\n"
            "id:5:initdefault:\n"
            "x:5:respawn:/bin/foo:bar -a\n")
        sysinit = [item for item in entries if item["action"] == "sysinit"]
        self.assertEqual(len(sysinit), 2)
        self.assertEqual(sysinit[0]["command"], "/usr/etc/rcS")
        self.assertEqual(sysinit[1]["command"], "/etc/init.d/rcS S boot")
        respawn = next(item for item in entries if item["action"] == "respawn")
        self.assertEqual(respawn["command"], "/bin/foo:bar -a")

    def test_script_argv_reproduces_rc_common_shebang_argument(self):
        _write(self.root, "etc/rc.common", "#!/bin/sh\n")
        _write(self.root, "etc/init.d/nginx",
               "#!/bin/sh /etc/rc.common\nSTART=80\n")
        self.assertEqual(
            init_runtime.script_argv(self.root, "etc/init.d/nginx", "start"),
            ["/bin/sh", "/etc/rc.common", "/etc/init.d/nginx", "start"])

    def test_script_argv_handles_plain_shebang_and_elf(self):
        _write(self.root, "bin/run", "#!/bin/sh\necho hi\n")
        self.assertEqual(
            init_runtime.script_argv(self.root, "bin/run", "arg"),
            ["/bin/sh", "/bin/run", "arg"])
        _write(self.root, "bin/busybox", b"\x7fELF" + b"\0" * 16)
        self.assertEqual(
            init_runtime.script_argv(self.root, "bin/busybox", "sh"),
            ["/bin/busybox", "sh"])

    def test_inittab_sysinit_is_the_first_plan(self):
        _write(self.root, "etc/inittab", "si::sysinit:/usr/etc/rcS\n")
        _write(self.root, "usr/etc/rcS", "#!/bin/sh\necho boot\n")
        plan = init_runtime.discover_init_plan(self.root)
        self.assertEqual(plan["mode"], "inittab")
        self.assertEqual(plan["source"], "inittab:sysinit")
        step = plan["steps"][0]
        self.assertEqual(step["kind"], "init_command")
        self.assertEqual(step["argv"], ["/bin/sh", "/usr/etc/rcS"])
        self.assertEqual(step["script"], "usr/etc/rcS")

    def test_missing_inittab_target_falls_back_to_procd_and_rc_d(self):
        _write(self.root, "etc/inittab", "si::sysinit:/etc/init.d/rcS\n")
        _write(self.root, "etc/rc.common", "#!/bin/sh\n")
        _write(self.root, "etc/rc.d/S80nginx",
               "#!/bin/sh /etc/rc.common\nSTART=80\n")
        _write(self.root, "sbin/procd", b"\x7fELF" + b"\0" * 16)
        plan = init_runtime.discover_init_plan(self.root)
        self.assertEqual(plan["mode"], "procd-rc.d")
        self.assertEqual([step["kind"] for step in plan["steps"]],
                         ["init_daemon", "init_command"])
        self.assertEqual(plan["steps"][0]["argv"], ["/sbin/procd"])
        self.assertEqual(
            plan["steps"][1]["argv"],
            ["/bin/sh", "/etc/rc.common", "/etc/rc.d/S80nginx", "boot"])
        self.assertTrue(any("inittab sysinit target missing" in item
                            for item in plan["warnings"]))

    def test_procd_plan_starts_ubusd_when_present(self):
        _write(self.root, "etc/inittab", "si::sysinit:/etc/init.d/rcS\n")
        _write(self.root, "etc/rc.common", "#!/bin/sh\n")
        _write(self.root, "etc/rc.d/S80nginx",
               "#!/bin/sh /etc/rc.common\nSTART=80\n")
        _write(self.root, "sbin/procd", b"\x7fELF" + b"\0" * 16)
        _write(self.root, "sbin/ubusd", b"\x7fELF" + b"\0" * 16)
        plan = init_runtime.discover_init_plan(self.root)
        self.assertEqual(plan["mode"], "procd-rc.d")
        self.assertEqual(plan["steps"][0]["argv"], ["/sbin/procd"])
        self.assertEqual(plan["steps"][1]["argv"], ["/sbin/ubusd"])
        self.assertEqual(
            plan["steps"][2]["argv"],
            ["/bin/sh", "/etc/rc.common", "/etc/rc.d/S80nginx", "boot"])

    def test_rcs_fallback_without_inittab(self):
        _write(self.root, "etc/init.d/rcS", "#!/bin/sh\necho rcS\n")
        plan = init_runtime.discover_init_plan(self.root)
        self.assertEqual(plan["mode"], "rcS")
        self.assertEqual(plan["steps"][0]["argv"],
                         ["/bin/sh", "/etc/init.d/rcS"])

    def test_empty_rootfs_plan_is_explicit(self):
        plan = init_runtime.discover_init_plan(self.root / "absent")
        self.assertEqual(plan["mode"], "none")
        self.assertEqual(plan["steps"], [])
        self.assertTrue(plan["warnings"])


class TestProcessObservation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "rootfs"
        self.root.mkdir(parents=True)
        self.proc = Path(self.tmp.name) / "proc"
        (self.proc / "123").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_proc_stat_handles_parens_and_expected_field_indices(self):
        parsed = init_runtime._parse_proc_stat(
            _proc_stat(123, "httpd (worker)"))
        self.assertEqual(parsed["pid"], 123)
        self.assertEqual(parsed["comm"], "httpd (worker)")
        self.assertEqual(parsed["state"], "S")
        self.assertEqual(parsed["ppid"], 1)
        self.assertEqual(parsed["num_threads"], 3)
        self.assertEqual(parsed["start_ticks"], 12345)
        self.assertEqual(parsed["rss"], 500)

    def test_target_argv_strips_qemu_launcher(self):
        self.assertEqual(
            init_runtime.target_argv(
                ["qemu-mips-static", "/usr/sbin/httpd", "-h"]),
            ["/usr/sbin/httpd", "-h"])
        self.assertEqual(
            init_runtime.target_argv([
                "/usr/libexec/qemu-binfmt/aarch64-binfmt-P",
                "/bin/sh", "/bin/sh", "/etc/init.d/rc", "S"]),
            ["/bin/sh", "/etc/init.d/rc", "S"])
        self.assertEqual(
            init_runtime.target_argv(["/usr/sbin/httpd", "-h"]),
            ["/usr/sbin/httpd", "-h"])

    def test_scan_fake_proc_tree_accepts_relative_chroot_argv(self):
        target = _write(self.root, "usr/sbin/httpd", b"httpd-binary")
        _write(self.proc, "123/stat", _proc_stat(123, "httpd"))
        _write(self.proc, "123/cmdline",
               b"usr/sbin/httpd\x00-h\x00")
        _write(self.proc, "123/wchan", "0")
        _write(self.proc, "stat", "btime 1000\n")
        snapshot = init_runtime.scan_process_tree(
            self.root, proc_root=self.proc, match_root=False,
            include_files=False)
        process = snapshot["processes"][0]
        self.assertEqual(process["target_argv"], ["usr/sbin/httpd", "-h"])
        self.assertEqual(process["binary_path"], "/usr/sbin/httpd")
        self.assertEqual(process["binary_sha256"],
                         hashlib.sha256(target.read_bytes()).hexdigest())

    def test_scan_fake_proc_tree_keeps_target_identity(self):
        target = _write(self.root, "usr/sbin/httpd", b"httpd-binary")
        _write(self.proc, "123/stat", _proc_stat(123, "qemu-mips-static"))
        _write(self.proc, "123/cmdline",
               b"qemu-mips-static\x00/usr/sbin/httpd\x00-h\x00")
        _write(self.proc, "123/wchan", "0")
        _write(self.proc, "stat", "btime 1000\n")
        snapshot = init_runtime.scan_process_tree(
            self.root, proc_root=self.proc, match_root=False,
            include_files=False)
        self.assertTrue(snapshot["supported"])
        process = snapshot["processes"][0]
        self.assertEqual(process["target_argv"], ["/usr/sbin/httpd", "-h"])
        self.assertEqual(process["binary_path"], "/usr/sbin/httpd")
        self.assertEqual(process["binary_sha256"],
                         hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertEqual(snapshot["children"], {"1": [123]})

    def test_listener_rows_use_socket_inode_owner(self):
        net = self.proc / "net"
        net.mkdir()
        (net / "tcp").write_text(
            "  sl local_address rem_address st tx_queue:rx_queue "
            "tr:tm->when retrnsmt uid timeout inode\n"
            "   0: 00000000:0050 00000000:0000 0A "
            "00000000:00000000 00:00000000 00000000 0 0 12345 1 0 0 0\n"
            "   1: 00000000:0051 00000000:0000 01 "
            "00000000:00000000 00:00000000 00000000 0 0 54321 1 0 0 0\n",
            encoding="utf-8")
        process = {
            "pid": 123, "ppid": 1, "state": "S", "start_time": 10.0,
            "cmdline": ["qemu-mips-static", "/usr/sbin/httpd"],
            "target_binary": "/usr/sbin/httpd", "binary_sha256": "a" * 64,
        }
        rows = init_runtime._listener_rows(
            self.proc, {"12345": [123]}, {123: process})
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["protocol"], "tcp")
        self.assertEqual(row["address"], "0.0.0.0")
        self.assertEqual(row["port"], 80)
        self.assertEqual(row["owner_pids"], [123])
        self.assertEqual(row["owners"][0]["target_binary"],
                         "/usr/sbin/httpd")

    def test_zombie_process_becomes_a_blocker(self):
        _write(self.proc, "123/stat", _proc_stat(123, "httpd", state="Z"))
        _write(self.proc, "123/cmdline", b"qemu-mips-static\x00/bin/httpd\x00")
        snapshot = init_runtime.scan_process_tree(
            self.root, proc_root=self.proc, match_root=False,
            include_files=False)
        self.assertEqual(
            snapshot["blockers"][0]["kind"], "unreaped_zombie")
        self.assertEqual(snapshot["summary"]["zombie_count"], 1)

    def test_mountinfo_parser_filters_inside_rootfs_and_decodes_space(self):
        root = self.root
        mountinfo = Path(self.tmp.name) / "mountinfo"
        mountinfo.write_text(
            "36 35 98:0 /tmp/etc /tmp/elsewhere rw - ramfs none rw\n"
            f"37 35 98:0 /tmp/etc {root}/etc rw,relatime - ramfs none rw\n"
            f"38 35 98:0 /tmp/dev {root}/dev rw - tmpfs tmpfs rw\n"
            f"39 35 98:0 /tmp/x {root}/with\\040space rw - tmpfs tmpfs rw\n",
            encoding="utf-8")
        mounts = init_runtime.mounts_under(
            root, mountinfo_path=mountinfo)
        paths = [item["mountpoint"] for item in mounts]
        self.assertIn(str(root / "etc"), paths)
        self.assertIn(str(root / "dev"), paths)
        self.assertIn(str(root / "with space"), paths)
        self.assertFalse(any("elsewhere" in item for item in paths))

    def test_release_new_mounts_unmounts_deepest_first(self):
        root = self.root
        current = [
            {"mountpoint": str(root / "proc"), "fstype": "proc"},
            {"mountpoint": str(root / "dev"), "fstype": "tmpfs"},
            {"mountpoint": str(root / "dev" / "pts"), "fstype": "devpts"},
        ]
        calls = []

        class Completed:
            returncode = 0
            stderr = ""

        def fake_run(args, **kwargs):
            calls.append(args)
            return Completed()

        with patch.object(init_runtime, "mounts_under", return_value=current), \
                patch.object(init_runtime.subprocess, "run",
                             side_effect=fake_run):
            released = init_runtime.release_new_mounts(
                root, [str(root / "proc")], log=lambda *a, **k: None)
        self.assertEqual([item["mountpoint"] for item in released],
                         [str(root / "dev" / "pts"), str(root / "dev")])
        self.assertEqual([call[-1] for call in calls],
                         [str(root / "dev" / "pts"), str(root / "dev")])


class TestInitRuntimeRunner(unittest.TestCase):
    def test_runner_records_new_processes_and_listeners_and_cleans_up(self):
        created = []

        class FakeExecutor:
            def __init__(self, *args, **kwargs):
                self.calls = []
                self.terminated = False
                created.append(self)

            def run(self, adapter):
                self.calls.append(adapter)
                return {"status": "executed", "history": [{
                    "result": {"ok": True, "pid": 101,
                               "log": "/tmp/fake.log"}}]}

            def process_tails(self, limit=800):
                return [{"pid": 101, "returncode": None,
                         "output": "boot log"}]

            def terminate_children(self):
                self.terminated = True

        base = {"processes": [{"pid": 10}], "listeners": []}
        after = {
            "processes": [{"pid": 10}, {"pid": 101}],
            "listeners": [{"protocol": "tcp", "address": "0.0.0.0",
                           "port": 80, "inode": "1"}],
        }
        plan = {
            "schema": init_runtime.PLAN_SCHEMA,
            "steps": [{"kind": "init_command", "source": "inittest",
                       "argv": ["/bin/sh", "/etc/init.d/rcS"]}],
        }
        with tempfile.TemporaryDirectory() as td:
            with patch("mango.dynamic.adapter_executor.AdapterExecutor",
                       FakeExecutor), patch.object(
                    init_runtime, "scan_process_tree",
                    side_effect=[base, after, after]):
                result = init_runtime.InitRuntimeRunner(
                    td, settle=0, manage_mounts=False,
                    log=lambda *a, **k: None).run(
                        plan=plan, keep_running=False)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["cleanup"], "terminated")
        self.assertEqual(result["steps"][0]["new_pids"], [101])
        self.assertEqual(result["steps"][0]["new_listeners"][0]["port"], 80)
        self.assertEqual(result["steps"][0]["direct_process"]["pid"], 101)
        self.assertTrue(result["steps"][0]["direct_process"]["alive"])
        self.assertTrue(created[0].terminated)
        self.assertEqual(created[0].calls[0]["actions"][0]["steps"][0]["kind"],
                         "start_process")

    def test_compact_result_keeps_identity_and_drops_large_snapshots(self):
        raw = {
            "schema": init_runtime.SCHEMA,
            "status": "observed",
            "plan": {"mode": "inittab", "source": "inittab:sysinit",
                     "warnings": ["w"]},
            "steps": [{
                "index": 0, "kind": "init_command",
                "source": "inittab:sysinit",
                "argv": ["/bin/sh", "/etc/init.d/rcS"],
                "direct_process": {"pid": 42, "alive": False,
                                   "returncode": 1,
                                   "log_tail": "x" * 1000},
                "new_pids": [43],
                "new_listeners": [{
                    "protocol": "tcp", "address": "0.0.0.0", "port": 80,
                    "owner_pids": [43],
                    "owners": [{"pid": 43, "target_binary": "/bin/httpd",
                                "binary_sha256": "a" * 64,
                                "start_time": 1.0}],
                }],
                "snapshot": {"large": "drop-me"},
            }],
            "started_steps": 1, "failed_steps": 0,
            "cleanup": "terminated", "elapsed_s": 1.2,
            "final_runtime": {
                "processes": [{
                    "pid": 43, "ppid": 1, "state": "S",
                    "name": "qemu-aarch64-static",
                    "target_argv": ["/bin/httpd"],
                    "target_binary": "/bin/httpd",
                    "binary_sha256": "a" * 64,
                    "start_time": 1.0, "wchan": "0",
                }],
                "listeners": [{
                    "protocol": "tcp", "address": "0.0.0.0", "port": 80,
                    "owner_pids": [43],
                    "owners": [{"pid": 43, "target_binary": "/bin/httpd",
                                "binary_sha256": "a" * 64,
                                "start_time": 1.0}],
                }],
                "blockers": [{"kind": "io_wait", "resource": "pid:43"}],
                "summary": {"process_count": 1, "listener_count": 1},
                "mounts": [{"mountpoint": "/tmp/rootfs/tmp",
                            "fstype": "tmpfs"}],
            },
        }
        compact = init_runtime.compact_result(raw)
        self.assertEqual(compact["mode"], "inittab")
        self.assertEqual(compact["listeners"][0]["port"], 80)
        self.assertEqual(compact["processes"][0]["target_binary"],
                         "/bin/httpd")
        self.assertEqual(compact["blockers"][0]["kind"], "io_wait")
        self.assertEqual(len(compact["steps"][0]["direct_process"]["log_tail"]),
                         600)
        self.assertNotIn("snapshot", compact["steps"][0])

    def test_compact_result_carries_structured_blockers_and_candidates(self):
        compact = init_runtime.compact_result({
            "schema": init_runtime.SCHEMA, "status": "observed",
            "steps": [],
            "blockers": [{"kind": "generic_netlink_unavailable",
                          "resource": "generic_netlink",
                          "layer": "kernel_or_driver",
                          "tier_hint": "B", "requires_tier_b": True}],
            "blocker_summary": {"total": 1, "requires_tier_b": 1},
            "intervention_candidates": [{
                "action": "escalate_tier_b",
                "blockers": [{"kind": "generic_netlink_unavailable"}],
            }],
        })
        self.assertEqual(compact["blockers"][0]["tier_hint"], "B")
        self.assertEqual(compact["blocker_summary"]["total"], 1)
        self.assertEqual(compact["intervention_candidates"][0]["action"],
                         "escalate_tier_b")


class TestWaitForRuntime(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "rootfs"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_port_condition_matches_wildcard_listener(self):
        snapshot = {"listeners": [{
            "protocol": "tcp", "address": "0.0.0.0", "port": 80}]}
        result = init_runtime.wait_for_runtime(
            self.root,
            [{"kind": "port", "port": 80, "host": "192.168.0.1"}],
            timeout=0.1, scan=lambda _root: snapshot, poll=0, log=None)
        self.assertTrue(result["satisfied"])
        self.assertEqual(result["polls"], 1)
        self.assertEqual(result["conditions"][0]["port"], 80)

    def test_path_condition_appears_inside_rootfs(self):
        target = self.root / "var" / "run" / "service.sock"
        target.parent.mkdir(parents=True)
        target.write_text("socket", encoding="utf-8")
        result = init_runtime.wait_for_runtime(
            self.root, [{"kind": "path", "path": "/var/run/service.sock"}],
            timeout=0.1, scan=lambda _root: {"listeners": []},
            poll=0, log=None)
        self.assertTrue(result["satisfied"])
        self.assertEqual(result["polls"], 1)

    def test_missing_port_times_out_with_last_snapshot(self):
        empty = {"listeners": []}
        result = init_runtime.wait_for_runtime(
            self.root, [{"kind": "port", "port": 80}],
            timeout=0.03, scan=lambda _root: empty, poll=0.01, log=None)
        self.assertFalse(result["satisfied"])
        self.assertGreaterEqual(result["polls"], 2)
        self.assertEqual(result["snapshot"], empty)

    def test_host_mismatch_is_not_satisfied(self):
        snapshot = {"listeners": [{
            "protocol": "tcp", "address": "127.0.0.1", "port": 80}]}
        result = init_runtime.wait_for_runtime(
            self.root,
            [{"kind": "port", "port": 80, "host": "192.168.0.1"}],
            timeout=0.01, scan=lambda _root: snapshot, poll=0, log=None)
        self.assertFalse(result["satisfied"])

    def test_fresh_listener_rejects_pre_existing_socket(self):
        listener = {"protocol": "tcp", "address": "0.0.0.0",
                    "port": 80, "inode": "1", "owner_pids": [10],
                    "owners": [{"pid": 10, "target_binary": "/bin/old"}]}
        baseline = {"listeners": [listener]}
        current = {"listeners": [listener]}
        result = init_runtime.wait_for_runtime(
            self.root, [{"kind": "port", "port": 80,
                         "host": "127.0.0.1", "fresh_listener": True}],
            timeout=0.01, scan=lambda _root: current, poll=0,
            baseline=baseline, log=None)
        self.assertFalse(result["satisfied"])
        self.assertEqual(
            result["conditions"][0]["matched_listeners"], [])

    def test_fresh_listener_reports_new_owner_identity(self):
        old = {"protocol": "tcp", "address": "0.0.0.0", "port": 80,
               "inode": "1", "owner_pids": [10]}
        new = {"protocol": "tcp", "address": "0.0.0.0", "port": 80,
               "inode": "2", "owner_pids": [20],
               "owners": [{"pid": 20, "start_time": 100.0,
                           "target_binary": "/bin/httpd",
                           "binary_sha256": "b" * 64}]}
        result = init_runtime.wait_for_runtime(
            self.root, [{"kind": "port", "port": 80,
                         "fresh_listener": True}],
            timeout=0.01, scan=lambda _root: {"listeners": [new]},
            poll=0, baseline={"listeners": [old]}, log=None)
        self.assertTrue(result["satisfied"])
        matched = result["conditions"][0]["matched_listeners"][0]
        self.assertEqual(matched["inode"], "2")
        self.assertEqual(matched["owners"][0]["pid"], 20)
        self.assertEqual(matched["owners"][0]["target_binary"], "/bin/httpd")

    def test_expected_listener_binary_filters_wrong_service(self):
        listener = {
            "protocol": "tcp", "address": "0.0.0.0", "port": 80,
            "inode": "2", "owner_pids": [20],
            "owners": [{"pid": 20, "target_binary": "/bin/other",
                        "binary_sha256": "a" * 64}],
        }
        result = init_runtime.wait_for_runtime(
            self.root, [{
                "kind": "port", "port": 80,
                "expected_binaries": ["/usr/sbin/httpd"],
            }], timeout=0.01,
            scan=lambda _root: {"listeners": [listener]}, poll=0,
            log=None)
        self.assertFalse(result["satisfied"])

    def test_expected_binary_and_sha_must_both_match(self):
        good = {
            "protocol": "tcp", "address": "0.0.0.0", "port": 80,
            "inode": "2", "owner_pids": [20],
            "owners": [{"pid": 20, "target_binary": "/usr/sbin/httpd",
                        "binary_sha256": "b" * 64}],
        }
        result = init_runtime.wait_for_runtime(
            self.root, [{
                "kind": "port", "port": 80,
                "expected_binaries": ["/usr/sbin/httpd"],
                "expected_binary_sha256": ["b" * 64],
            }], timeout=0.01,
            scan=lambda _root: {"listeners": [good]}, poll=0, log=None)
        self.assertTrue(result["satisfied"])
        mismatch = dict(good)
        mismatch["owners"] = [dict(good["owners"][0],
                                   binary_sha256="c" * 64)]
        result = init_runtime.wait_for_runtime(
            self.root, [{
                "kind": "port", "port": 80,
                "expected_binaries": ["/usr/sbin/httpd"],
                "expected_binary_sha256": ["b" * 64],
            }], timeout=0.01,
            scan=lambda _root: {"listeners": [mismatch]}, poll=0,
            log=None)
        self.assertFalse(result["satisfied"])

    def test_prepare_wait_conditions_hashes_expected_binary(self):
        binary = self.root / "bin" / "httpd"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"httpd")
        prepared = init_runtime.prepare_wait_conditions(
            self.root,
            [{"kind": "port", "port": 80,
              "expected_binaries": ["/bin/httpd"]}])
        condition = prepared[0]
        self.assertTrue(condition["fresh_listener"])
        self.assertEqual(condition["expected_binaries"], ["/bin/httpd"])
        self.assertEqual(
            condition["expected_binary_sha256"],
            [hashlib.sha256(b"httpd").hexdigest()])

    def test_verify_listener_identity_checks_path_and_sha(self):
        binary = self.root / "bin" / "httpd"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"httpd")
        digest = hashlib.sha256(b"httpd").hexdigest()
        snapshot = {
            "supported": True,
            "listeners": [{
                "protocol": "tcp", "address": "0.0.0.0",
                "port": 80, "inode": "1",
                "owners": [{"target_binary": "/bin/httpd",
                            "binary_sha256": digest}],
            }],
            "summary": {"listener_count": 1},
        }
        result = init_runtime.verify_listener_identity(
            self.root, port=80, expected_binaries=["/bin/httpd"],
            snapshot=snapshot)
        self.assertTrue(result["verified"])
        self.assertEqual(result["matched"][0]["port"], 80)
        mismatch = {
            **snapshot,
            "listeners": [{**snapshot["listeners"][0], "owners": [{
                "target_binary": "/bin/httpd",
                "binary_sha256": "0" * 64}]}],
        }
        result = init_runtime.verify_listener_identity(
            self.root, port=80, expected_binaries=["/bin/httpd"],
            snapshot=mismatch)
        self.assertFalse(result["verified"])


if __name__ == "__main__":
    unittest.main()

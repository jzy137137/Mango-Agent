"""Tests for the new-firmware runtime->auto_loop connector."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from mango.dynamic import new_firmware_runner


class TestNewFirmwareRunner(unittest.TestCase):
    def test_host_source_allowlist_uses_adapter_directories(self):
        adapter = {"actions": [{"steps": [
            {"kind": "copy_host_file",
             "args": {"src": "/home/u/assets/shim.so"}},
            {"kind": "copy_host_file",
             "args": {"src": "/home/u/other/nvram.bin"}},
            {"kind": "copy_host_file",
             "args": {"src": "qemu-mips-static"}},
        ]}]}
        self.assertEqual(
            new_firmware_runner._host_source_allowlist(adapter),
            ["/home/u/assets/", "/home/u/other/"])

    def test_direct_runner_mounts_proc_before_executing_adapter(self):
        with tempfile.TemporaryDirectory() as temp:
            rootfs = Path(temp) / "rootfs"
            rootfs.mkdir()
            reports = Path(temp) / "reports"
            reports.mkdir()
            binary = rootfs / "httpd"
            binary.write_bytes(b"x")
            adapter = Path(temp) / "adapter.json"
            adapter.write_text('{"actions": []}', encoding="utf-8")
            exe = MagicMock()
            exe.preflight.return_value = []
            exe.run.return_value = {"status": "executed"}
            exe.finalize_acceptance.side_effect = lambda _adapter, result: result
            with patch.object(new_firmware_runner, "AdapterExecutor",
                              return_value=exe), \
                    patch.object(new_firmware_runner, "_service_identity_for",
                                 return_value={"verified": True}), \
                    patch.object(new_firmware_runner, "_queued_folders",
                                 return_value=[]), \
                    patch.object(new_firmware_runner, "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner, "_terminate_rootfs_processes"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"), \
                    patch.object(new_firmware_runner.auto_batch, "load_reports",
                                 return_value=[]), \
                    patch.object(new_firmware_runner.auto_batch,
                                 "firmware_endpoints", return_value=[]), \
                    patch("mango.dynamic.runtime_env.ensure_proc_mounts") as mount:
                result = new_firmware_runner.run_new_firmware(
                    str(rootfs), reports, str(binary), str(adapter),
                    log=lambda *_args: None)
        mount.assert_called_once()
        self.assertEqual(result["stage"], "dynamic_done")

    def test_service_binary_paths_are_rootfs_relative(self):
        self.assertEqual(
            new_firmware_runner.service_binary_paths(
                "/tmp/rootfs", "/tmp/rootfs/usr/sbin/httpd"),
            ["/usr/sbin/httpd"])
        self.assertEqual(
            new_firmware_runner.service_binary_paths(
                "/tmp/rootfs", "/usr/sbin/httpd"), [])

    def test_expected_service_binaries_include_adapter_start_commands(self):
        adapter = {"actions": [{"name": "start", "steps": [
            {"kind": "start_process", "args": {"argv": ["/bin/httpd"]}},
            {"kind": "start_process",
             "args": {"argv": ["/usr/sbin/cfmd"]}},
        ]}]}
        expected = new_firmware_runner.expected_service_binaries(
            "/tmp/rootfs", "/tmp/rootfs/usr/sbin/httpd", adapter)
        self.assertEqual(
            expected, ["/bin/httpd", "/usr/sbin/cfmd", "/usr/sbin/httpd"])

    def test_queued_folders_includes_review_only_mapped_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            reports = Path(td) / "reports"
            folder = reports / "8bcc0"
            folder.mkdir(parents=True)
            (folder / "report.json").write_text(json.dumps({
                "function": "sub_8BCC0", "address": "0x8bcc0",
                "flow": {"chains": [{
                    "source": {"api": "sub_8B1E4",
                               "kind": "controllability_unverified"},
                    "sink": {"api": "fprintf"}}]},
                "keep": {"function": "sub_8BCC0", "address": "0x8bcc0",
                         "decision": "review", "keep_count": 0,
                         "review_count": 1,
                         "chains": [{"chain_index": 0,
                                     "decision": "review"}]},
                "endpoints": [{
                    "endpoint": "/create_sdn_profile.cgi",
                    "handler": "sub_8BCC0",
                    "handler_address": "0x8bcc0",
                    "mapping_status": "found"}],
            }), encoding="utf-8")
            folders = new_firmware_runner._queued_folders(reports)
        self.assertEqual([item.name for item in folders], ["8bcc0"])

    def test_queued_folders_skips_reports_without_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, queue in (("a", [{"chain_index": 0}]), ("b", [])):
                (root / name).mkdir()
                (root / name / "report.json").write_text(
                    json.dumps({"function": name, "dynamic_queue": queue}), encoding="utf-8")
            self.assertEqual([p.name for p in new_firmware_runner._queued_folders(root)], ["a"])

    def test_discover_runtime_adapter_calls_staged_then_composer(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            with patch("mango.dynamic.staged_discovery.StagedDiscoveryAgent") as staged_cls, \
                    patch("mango.dynamic.adapter_composer.AdapterComposer") as comp_cls, \
                    patch("mango.dynamic.discovery_agent.DiscoveryWorkspace") as ws_cls:
                staged_cls.return_value.run.return_value = {
                    "status": "facts_extracted", "service_script": "etc/rc.d/rcS"}
                comp_cls.return_value.compose.return_value = {
                    "status": "adapter_proposed", "adapter": {"actions": []}}
                out = new_firmware_runner.discover_runtime_adapter(
                    tmp, cfg, log=lambda *a: None)
        self.assertEqual(out["status"], "adapter_proposed")
        staged_cls.assert_called_once()
        comp_cls.assert_called_once()
        comp_cls.return_value.compose.assert_called_once_with(
            {"status": "facts_extracted", "service_script": "etc/rc.d/rcS"})
        ws_cls.assert_called_once_with(tmp)

    def test_discover_runtime_adapter_attaches_matched_support_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            with patch("mango.dynamic.staged_discovery.StagedDiscoveryAgent") as staged_cls, \
                    patch("mango.dynamic.adapter_composer.AdapterComposer") as comp_cls, \
                    patch("mango.dynamic.discovery_agent.DiscoveryWorkspace"), \
                    patch("mango.observation.support_profiles.match_profile",
                          return_value=({"name": "p", "_path": "x"}, "")):
                staged_cls.return_value.run.return_value = {
                    "status": "facts_extracted", "service_script": "etc/rcS"}
                comp_cls.return_value.compose.return_value = {
                    "status": "adapter_proposed", "adapter": {"actions": []}}
                out = new_firmware_runner.discover_runtime_adapter(
                    tmp, cfg, log=lambda *a: None)
        self.assertEqual(out["staged"]["support_profile"]["name"], "p")

    def test_discover_runtime_adapter_can_disable_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.json"
            cfg.write_text("{}", encoding="utf-8")
            captured = {}

            def compose(staged):
                captured["staged"] = staged
                return {"status": "adapter_proposed", "adapter": {"actions": []}}

            with patch("mango.dynamic.staged_discovery.StagedDiscoveryAgent") as staged_cls, \
                    patch("mango.dynamic.adapter_composer.AdapterComposer") as comp_cls, \
                    patch("mango.dynamic.discovery_agent.DiscoveryWorkspace"), \
                    patch("mango.observation.support_profiles.match_profile") as match:
                staged_cls.return_value.run.return_value = {
                    "status": "facts_extracted", "service_script": "rcS",
                    "briefing": {"runtime_profiles": [{"id": "tenda"}]}}
                comp_cls.return_value.compose.side_effect = compose
                new_firmware_runner.discover_runtime_adapter(
                    tmp, cfg, log=lambda *a: None,
                    use_support_profile=False, use_runtime_profiles=False)
            self.assertNotIn("support_profile", captured["staged"])
            self.assertEqual(captured["staged"]["briefing"]["runtime_profiles"], [])
            match.assert_not_called()


class TestRepairRunnerDynamicLifecycle(unittest.TestCase):
    def test_repair_pipeline_restarts_service_after_crash_before_next_report(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            rootfs = tmp / "rootfs"
            (rootfs / "bin").mkdir(parents=True)
            (rootfs / "bin/httpd").write_bytes(b"httpd")
            reports = tmp / "reports"
            for name, function in (("a", "A"), ("b", "B")):
                folder = reports / name
                folder.mkdir(parents=True)
                (folder / "report.json").write_text(
                    json.dumps({"function": function}), encoding="utf-8")
            adapter = {"name": "accepted", "actions": []}
            adapter_path = tmp / "adapter.json"
            staged_path = tmp / "staged.json"
            adapter_path.write_text(json.dumps(adapter), encoding="utf-8")
            staged_path.write_text("{}", encoding="utf-8")
            seen = []
            captured = []
            loop_kwargs = {}
            log_path = str(tmp / "httpd-service.log")

            class FakeLoop:
                def __init__(self, *args, **kwargs):
                    loop_kwargs.update(kwargs)

                def run(self):
                    return {"status": "accepted", "adapter": adapter,
                            "rounds": 1, "elapsed_s": 0.1,
                            "trace": [], "repair_history": []}

            def fake_run_for_folder(folder, **kwargs):
                captured.append(kwargs)
                seen.append(folder.name)
                if folder.name == "a":
                    return {"status": "positive", "dynamic_ran": True,
                            "environment": {},
                            "dynamic_verdicts": {"dynamic_crash": 1},
                            "positive_chains": [{"chain_index": 0}]}
                return {"status": "no_positive", "dynamic_ran": True,
                        "environment": {},
                        "dynamic_verdicts": {"dynamic_no_crash": 1},
                        "positive_chains": []}

            with patch(
                    "mango.dynamic.repair_loop.AutoRepairLoop", FakeLoop), \
                    patch.object(new_firmware_runner, "_queued_folders",
                                 return_value=[reports / "a", reports / "b"]), \
                    patch.object(new_firmware_runner.auto_batch,
                                 "load_reports", return_value=[]), \
                    patch.object(new_firmware_runner.auto_loop,
                                 "run_for_folder", fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_restart_accepted_service",
                                 return_value={"ok": True,
                                               "status": "executed"}) as restart, \
                    patch.object(new_firmware_runner, "_service_identity_for",
                                 return_value={"verified": True,
                                               "marker": "identity"}), \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner,
                                 "_terminate_rootfs_processes"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_with_repair(
                    str(rootfs), str(reports), str(rootfs / "bin/httpd"),
                    str(staged_path), str(adapter_path),
                    host="192.168.0.1", port=80, arch="arm",
                    auto_endpoint=False, chat=lambda *a, **k: "{}",
                    max_rounds=1, acceptance=[], use_support_profile=False,
                    coverage_feedback=False, init_runtime_probe=False,
                    capture_log=log_path,
                    init_probe_timeout=3.5, init_probe_settle=0.25,
                    init_probe_max_commands=3, init_probe_wait_timeout=7.0,
                    log=lambda *a: None)
        self.assertEqual(seen, ["a", "b"])
        self.assertEqual(restart.call_count, 1)
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["positive_count"], 1)
        self.assertEqual(result["service_restarts"][0]["before_folder"], "b")
        self.assertEqual(result["service_restarts"][0]["scope"], "report")
        self.assertEqual(
            result["service_restarts"][0]["service_identity"]["marker"],
            "identity")
        self.assertTrue(callable(
            captured[0]["dynamic_kwargs"].get("chain_restart")))
        self.assertEqual(captured[0]["dynamic_kwargs"].get("capture_log"),
                         log_path)
        self.assertTrue(result["run_conditions"]["canonical"]["dynamic"]
                        ["capture_log_enabled"])
        self.assertEqual(
            result["run_conditions"]["canonical"]["dynamic"]
            ["capture_log_path"], log_path)
        self.assertEqual(loop_kwargs["init_probe_timeout"], 3.5)
        self.assertEqual(loop_kwargs["init_probe_settle"], 0.25)
        self.assertEqual(loop_kwargs["init_probe_max_commands"], 3)
        self.assertEqual(loop_kwargs["init_probe_wait_timeout"], 7.0)
        self.assertEqual(result["run_conditions"]["canonical"]["init_probe"], {
            "timeout": 3.5,
            "settle": 0.25,
            "max_commands": 3,
            "wait_timeout": 7.0,
        })


class TestAcceptedAdapterReuse(unittest.TestCase):
    def test_recovers_basic_auth_and_get_control_from_accepted_adapter(self):
        adapter = {"actions": [{"name": "session", "steps": [
            {"kind": "http_request", "args": {
                "method": "GET", "path": "/login.cgi",
                "headers": {"Authorization": "Basic YWRtaW46YWRtaW4="}}},
            {"kind": "http_request", "args": {
                "method": "POST", "path": "/login/Auth",
                "headers": {"Authorization": "Basic YWRtaW46YWRtaW4="},
                "body": "username=admin"}},
        ]}]}
        self.assertEqual(
            new_firmware_runner._accepted_auth_credential(adapter),
            "admin:admin")
        control = new_firmware_runner._accepted_control_request(adapter)
        self.assertEqual(control["method"], "GET")
        self.assertEqual(control["path"], "/login.cgi")
        self.assertEqual(
            control["headers"].get("Authorization"),
            "Basic YWRtaW46YWRtaW4=")

    def test_post_only_adapter_keeps_default_get_root_control(self):
        adapter = {"actions": [{"name": "login", "steps": [
            {"kind": "http_request", "args": {
                "method": "POST", "path": "/login/Auth",
                "headers": {"Authorization": "Basic YWRtaW46YWRtaW4="},
                "body": "username=admin"}},
        ]}]}
        self.assertIsNone(
            new_firmware_runner._accepted_control_request(adapter))
        self.assertEqual(
            new_firmware_runner._accepted_auth_credential(adapter),
            "admin:admin")


class TestLiveRunner(unittest.TestCase):
    def test_live_runner_sets_one_shot_false_for_external_service(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            (reports / "f").mkdir(parents=True)
            (reports / "f" / "report.json").write_text(json.dumps(
                {"function": "f", "dynamic_queue": [{}]}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text('{"actions": []}', encoding="utf-8")
            captured = {}
            log_path = str(tmp / "httpd-service.log")

            def fake_run_for_folder(folder, **kw):
                captured.update(kw)
                return {"status": "no_positive", "dynamic_verdicts": {},
                        "positive_chains": [], "dynamic_ran": True}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    capture_log=log_path,
                    service_identity_gate=True,
                    service_identity_record=True,
                    log=lambda *a: None)
            self.assertEqual(result["stage"], "dynamic_done")
            self.assertIs(captured["dynamic_kwargs"]["one_shot"], False)
            self.assertIs(captured["dynamic_kwargs"]["external_service"], True)
            self.assertIs(
                captured["dynamic_kwargs"]["child_signal_monitor"], True)
            self.assertIs(
                captured["dynamic_kwargs"]["service_identity_gate"], True)
            self.assertIs(
                captured["dynamic_kwargs"]["service_identity_record"], True)
            self.assertEqual(
                captured["dynamic_kwargs"]["service_identity_expected"],
                ["/httpd"])
            self.assertTrue(result["service_identity_gate"])
            self.assertTrue(result["run_conditions"]["canonical"]
                            ["dynamic"]["service_identity_gate"])
            self.assertEqual(captured["dynamic_kwargs"].get("capture_log"),
                             log_path)
            self.assertTrue(result["run_conditions"]["canonical"]["dynamic"]
                            ["capture_log_enabled"])
            self.assertEqual(
                result["run_conditions"]["canonical"]["dynamic"]
                ["capture_log_path"], log_path)

    def test_live_runner_unreachable_returns_precondition_failed(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            reports.mkdir()
            adapter = tmp / "adapter.json"
            adapter.write_text('{"actions": []}', encoding="utf-8")
            with patch.object(new_firmware_runner, "_service_reachable",
                              return_value=False), \
                    patch.object(new_firmware_runner.auto_loop,
                                 "run_for_folder",
                                 side_effect=AssertionError("should not run")):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    log=lambda *a: None)
            self.assertEqual(result["stage"], "dynamic_precondition_failed")
            self.assertEqual(result["status"], "service_unreachable")

    def test_live_runner_passes_accepted_auth_pre_requests(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            (reports / "f").mkdir(parents=True)
            (reports / "f" / "report.json").write_text(json.dumps(
                {"function": "f", "dynamic_queue": [{}]}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text(json.dumps({"actions": [
                {"name": "request_login_page", "steps": [
                    {"kind": "http_request",
                     "args": {"method": "GET", "path": "/login.asp"}}]},
                {"name": "reach_authenticated_request", "steps": [
                    {"kind": "http_request",
                     "args": {"method": "POST", "path": "/login.cgi",
                              "headers": {
                                  "Content-Type":
                                      "application/x-www-form-urlencoded"},
                              "body": "login_name=admin&login_pass="}}]},
            ]}), encoding="utf-8")
            captured = {}

            def fake_run_for_folder(folder, **kw):
                captured.update(kw)
                return {"status": "no_positive", "dynamic_verdicts": {},
                        "positive_chains": [], "dynamic_ran": True}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    log=lambda *a: None)
            self.assertEqual(result["stage"], "dynamic_done")
            auth = captured["dynamic_kwargs"]["pre_requests"]
            self.assertEqual([s["path"] for s in auth["steps"]],
                             ["/login.asp", "/login.cgi"])
            self.assertEqual(auth["steps"][1]["body"],
                             "login_name=admin&login_pass=")

    def test_live_runner_passes_accepted_basic_auth_and_control(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            (reports / "f").mkdir(parents=True)
            (reports / "f" / "report.json").write_text(json.dumps(
                {"function": "f", "dynamic_queue": [{}]}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text(json.dumps({"actions": [{
                "name": "authenticated_request", "steps": [{
                    "kind": "http_request", "args": {
                        "method": "GET", "path": "/login.cgi",
                        "headers": {
                            "Authorization": "Basic YWRtaW46YWRtaW4="}}}]}]}),
                encoding="utf-8")
            captured = {}

            def fake_run_for_folder(folder, **kw):
                captured.update(kw)
                return {"status": "no_positive", "dynamic_verdicts": {},
                        "positive_chains": [], "dynamic_ran": True}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_service_identity_for",
                                 return_value={"verified": False}), \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    log=lambda *a: None)
        self.assertEqual(result["stage"], "dynamic_done")
        dynamic = captured["dynamic_kwargs"]
        self.assertEqual(dynamic["auth"], "admin:admin")
        self.assertEqual(dynamic["control_request"]["path"], "/login.cgi")
        self.assertEqual(
            dynamic["control_request"]["headers"]["Authorization"],
            "Basic YWRtaW46YWRtaW4=")

    def test_live_runner_restarts_service_between_reports(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            for name in ("a", "b"):
                (reports / name).mkdir(parents=True)
                (reports / name / "report.json").write_text(json.dumps(
                    {"function": name, "dynamic_queue": [{}]}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text(json.dumps({"actions": [
                {"name": "start", "steps": [
                    {"kind": "start_process",
                     "args": {"argv": ["/bin/httpd"]}}]}]}), encoding="utf-8")
            seen = []

            def fake_run_for_folder(folder, **kw):
                seen.append(folder.name)
                return {"status": "no_positive", "dynamic_verdicts": {},
                        "positive_chains": [], "dynamic_ran": True}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 side_effect=[True, False]), \
                    patch.object(new_firmware_runner,
                                 "_restart_accepted_service",
                                 return_value={"ok": True, "status": "executed"}) as restart, \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    host="127.0.0.1", log=lambda *a: None)
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(seen, ["a", "b"])
        self.assertEqual(restart.call_count, 1)
        self.assertEqual(result["service_restarts"][0]["before_folder"], "b")

    def test_live_runner_restarts_after_crash_even_if_probe_is_up(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            for name in ("a", "b"):
                (reports / name).mkdir(parents=True)
                (reports / name / "report.json").write_text(json.dumps(
                    {"function": name, "dynamic_queue": [{}]}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text(json.dumps({"actions": [
                {"name": "start", "steps": [
                    {"kind": "start_process",
                     "args": {"argv": ["/bin/httpd"]}}]}]}), encoding="utf-8")

            def fake_run_for_folder(folder, **kw):
                if folder.name == "a":
                    return {"status": "positive",
                            "dynamic_verdicts": {"dynamic_crash": 1},
                            "positive_chains": [], "dynamic_ran": True}
                return {"status": "no_positive", "dynamic_verdicts": {},
                        "positive_chains": [], "dynamic_ran": True}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_restart_accepted_service",
                                 return_value={"ok": True,
                                               "status": "executed"}) as restart, \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    host="127.0.0.1", log=lambda *a: None)
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(restart.call_count, 1)
        self.assertEqual(result["service_restarts"][0]["before_folder"], "b")

    def test_live_runner_passes_chain_restart_callback_and_records_restart(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            (reports / "f").mkdir(parents=True)
            (reports / "f" / "report.json").write_text(json.dumps(
                {"function": "f", "dynamic_queue": [{}]}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text('{"actions": []}', encoding="utf-8")
            captured = {}

            def fake_run_for_folder(folder, **kw):
                callback = kw["dynamic_kwargs"].get("chain_restart")
                self.assertTrue(callable(callback))
                captured["record"] = callback(
                    before_chain_index=7, function="f")
                return {"status": "no_positive", "dynamic_verdicts": {},
                        "positive_chains": [], "dynamic_ran": True}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_restart_accepted_service",
                                 return_value={"ok": True,
                                               "status": "executed"}) as restart, \
                    patch.object(new_firmware_runner, "_service_identity_for",
                                 return_value={"verified": True,
                                               "marker": "identity"}), \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    host="127.0.0.1", log=lambda *a: None)
        self.assertEqual(restart.call_count, 1)
        record = result["service_restarts"][0]
        self.assertEqual(record["scope"], "chain")
        self.assertEqual(record["before_folder"], "f")
        self.assertEqual(record["before_chain_index"], 7)
        self.assertEqual(record["function"], "f")
        self.assertEqual(record["status"], "executed")
        self.assertEqual(record["service_identity"]["marker"], "identity")
        self.assertEqual(captured["record"]["scope"], "chain")

    def test_live_runner_passes_profile_disable_into_auto_loop(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            (reports / "f").mkdir(parents=True)
            (reports / "f" / "report.json").write_text(json.dumps(
                {"function": "f", "dynamic_queue": [{}]}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text('{"actions": []}', encoding="utf-8")
            captured = {}

            def fake_run_for_folder(folder, **kw):
                captured.update(kw)
                return {"status": "no_positive", "dynamic_verdicts": {},
                        "positive_chains": [], "dynamic_ran": True,
                        "environment": {"profile": None,
                                        "support_profile_enabled": False}}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner,
                                 "_terminate_rootfs_processes"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    use_support_profile=False, log=lambda *a: None)
            self.assertIs(captured["use_support_profile"], False)
            self.assertIs(result["dynamic_support_profile_enabled"], False)
            self.assertEqual(result["dynamic_profiles_used"], [])
            self.assertIs(result["records"][0]
                          ["dynamic_support_profile_enabled"], False)

    def test_live_runner_coverage_pass_adds_positive(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "rootfs"
            root.mkdir()
            reports = tmp / "reports"
            (reports / "f").mkdir(parents=True)
            (reports / "f" / "report.json").write_text(json.dumps(
                {"function": "f", "dynamic_queue": [{}]}), encoding="utf-8")
            (reports / "f" / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": str(root), "host": "127.0.0.1",
                                 "port": 80},
                "results": []}), encoding="utf-8")
            adapter = tmp / "adapter.json"
            adapter.write_text('{"actions": []}', encoding="utf-8")

            def fake_run_for_folder(folder, **kw):
                return {"status": "no_positive",
                        "dynamic_verdicts": {"dynamic_no_crash": 1},
                        "positive_chains": [], "dynamic_ran": True,
                        "environment": {"profile": None,
                                        "support_profile_enabled": False}}

            coverage_calls = []

            def fake_coverage(folder, **kw):
                coverage_calls.append((folder, kw))
                return {"positive_chains": [{"chain_index": 0,
                                              "function": "f"}]}

            with patch.object(new_firmware_runner.auto_loop, "run_for_folder",
                              fake_run_for_folder), \
                    patch.object(new_firmware_runner, "_service_reachable",
                                 return_value=True), \
                    patch.object(new_firmware_runner,
                                 "_cleanup_repaired_service"), \
                    patch.object(new_firmware_runner,
                                 "_terminate_rootfs_processes"), \
                    patch.object(new_firmware_runner, "_cleanup_rootfs_mounts"), \
                    patch.object(new_firmware_runner.auto_loop, "infer_dfilter",
                                 return_value=None), \
                    patch("mango.dynamic.dynamic_coverage_feedback."
                          "run_for_folder", fake_coverage):
                result = new_firmware_runner.run_new_firmware_live(
                    str(root), str(reports), str(root / "httpd"), str(adapter),
                    use_support_profile=False, coverage_feedback=True,
                    log=lambda *a: None)
            self.assertEqual(result["positive_count"], 1)
            self.assertEqual(result["coverage_feedback"]["folders_attempted"], 1)
            self.assertEqual(result["coverage_feedback"]["positive_functions"],
                             ["f"])
            record = result["records"][0]
            self.assertEqual(record["status"], "positive")
            self.assertEqual(record["coverage_positive_chains"][0]["verdict"],
                             "coverage_crash")
            self.assertEqual(coverage_calls[0][1]["sink_categories"], ("bof",))
            self.assertEqual(coverage_calls[0][1]["firmagent_candidates"], 4)


class TestAdapterHostPort(unittest.TestCase):
    def test_restart_safe_adapter_uses_main_start_action(self):
        adapter = {"actions": [
            {"name": "deps", "steps": [
                {"kind": "start_process",
                 "args": {"argv": ["/usr/sbin/csmanuds"]}}]},
            {"name": "start", "steps": [
                {"kind": "write_text", "args": {"path": "/dev/mtd3", "text": ""}},
                {"kind": "start_process",
                 "args": {"argv": ["/usr/bin/httpd"]}},
                {"kind": "wait_port",
                 "args": {"port": 80, "host": "192.168.123.254"}}]},
            {"name": "auth", "steps": [{"kind": "http_request", "args": {}}]},
        ]}
        restart = new_firmware_runner._restart_safe_adapter(adapter, 80)
        steps = restart["actions"][0]["steps"]
        self.assertEqual(restart["actions"][0]["name"], "restart_after_crash")
        self.assertEqual([step["kind"] for step in steps],
                         ["start_process", "wait_port"])
        self.assertEqual(steps[0]["args"]["argv"], ["/usr/bin/httpd"])

    def test_restart_accepted_service_runs_filtered_adapter(self):
        adapter = {"actions": [{"name": "start", "steps": [
            {"kind": "start_process", "args": {"argv": ["/bin/httpd"]}},
            {"kind": "wait_port", "args": {"port": 80, "host": "127.0.0.1"}},
        ]}]}
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(new_firmware_runner, "AdapterExecutor") as executor, \
                    patch.object(
                        new_firmware_runner,
                        "_terminate_rootfs_service_processes") as cleanup:
                executor.return_value.run.return_value = {"status": "executed"}
                result = new_firmware_runner._restart_accepted_service(
                    adapter, tmp, "127.0.0.1", 80, 4.0, log=lambda *a: None)
                cleanup_args = cleanup.call_args
        self.assertEqual(cleanup_args.args[0], tmp)
        self.assertEqual(cleanup_args.args[1], ["httpd"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "executed")
        passed = executor.return_value.run.call_args.args[0]
        self.assertEqual(passed["actions"][0]["name"], "restart_after_crash")
        self.assertEqual([step["kind"] for step in passed["actions"][0]["steps"]],
                         ["start_process", "wait_port"])

    def test_dynamic_marker_is_short_path_free_and_unique(self):
        one = new_firmware_runner._dynamic_marker("sub_419930")
        two = new_firmware_runner._dynamic_marker("sub_417280")
        self.assertEqual(len(one), 11)
        self.assertTrue(one.startswith("m"))
        self.assertNotIn("/", one)
        self.assertNotIn("\\", one)
        self.assertNotEqual(one, two)

    def test_dynamic_marker_command_uses_shell_builtin(self):
        command = new_firmware_runner._dynamic_marker_command("sub_413C60")
        marker = new_firmware_runner._dynamic_marker("sub_413C60")
        self.assertEqual(command, "echo x>" + marker)
        self.assertNotIn("touch", command)

    def test_dynamic_marker_command_prefers_existing_touch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "bin/touch").write_bytes(b"x")
            command = new_firmware_runner._dynamic_marker_command(
                "sub_419930", root)
        self.assertEqual(
            command, "touch " + new_firmware_runner._dynamic_marker("sub_419930"))

    def test_short_dynamic_marker_avoids_existing_two_char_names(self):
        first = new_firmware_runner._short_dynamic_marker("sub_413868")
        self.assertEqual(len(first), 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / first).write_text("x", encoding="utf-8")
            second = new_firmware_runner._short_dynamic_marker(
                "sub_413868", root)
        self.assertEqual(len(second), 2)
        self.assertNotEqual(second, first)

    def test_auth_pre_requests_only_for_login_post_sequence(self):
        adapter = {"actions": [
            {"name": "request_login_page", "steps": [
                {"kind": "http_request",
                 "args": {"method": "GET", "path": "/login.asp"}}]},
            {"name": "reach_authenticated_request", "steps": [
                {"kind": "http_request",
                 "args": {"method": "POST", "path": "/login.cgi",
                          "body": "login_name=admin&login_pass="}}]},
        ]}
        pre = new_firmware_runner._accepted_auth_pre_requests(adapter)
        self.assertEqual([step["path"] for step in pre["steps"]],
                         ["/login.asp", "/login.cgi"])
        self.assertEqual(pre["scope"], "chain")
        self.assertEqual(pre["steps"][1]["method"], "POST")
        self.assertIsNone(new_firmware_runner._accepted_auth_pre_requests(
            {"actions": [{"steps": [
                {"kind": "http_request",
                 "args": {"method": "GET", "path": "/login.html"}}]}]}))
        self.assertIsNone(new_firmware_runner._accepted_auth_pre_requests(
            {"actions": [{"name": "reach_authenticated_request", "steps": [
                {"kind": "http_request",
                 "args": {"method": "POST", "path": "/index.cgi"}}]}]}))

    def test_auth_pre_requests_recognizes_dhmapi_login(self):
        adapter = {"actions": [{"name": "reach_authenticated_request", "steps": [
            {"kind": "http_request", "args": {
                "method": "POST", "path": "/DHMAPI/",
                "headers": {"API-ACTION": "Login",
                            "Content-Type": "text/xml; charset=UTF-8"},
                "body": "<Envelope><Login><Username>Admin</Username></Login></Envelope>",
                "dhmapi_without_login": "Login"}}]}]}
        pre = new_firmware_runner._accepted_auth_pre_requests(adapter)
        self.assertIsNotNone(pre)
        self.assertEqual(pre["scope"], "chain")
        self.assertEqual(pre["steps"][0]["path"], "/DHMAPI/")
        self.assertEqual(pre["steps"][0]["dhmapi_without_login"], "Login")

    def test_auth_pre_requests_use_probe_bootstrap_and_action_login(self):
        adapter = {
            "probe": [
                {"kind": "http_request",
                 "args": {"method": "GET", "path": "/"}},
                {"kind": "http_request",
                 "args": {"method": "POST", "path": "/login/Auth",
                          "body": "username=admin&password=x"}},
            ],
            "actions": [{"name": "authenticate_admin", "steps": [
                {"kind": "http_request",
                 "args": {"method": "POST", "path": "/login/Auth",
                          "body": "username=admin&password=x"}}]}],
        }
        pre = new_firmware_runner._accepted_auth_pre_requests(adapter)
        self.assertEqual([step["path"] for step in pre["steps"]],
                         ["/", "/login/Auth", "/login/Auth"])
        self.assertEqual(pre["steps"][0]["method"], "GET")
        self.assertEqual(pre["steps"][1]["method"], "POST")
        self.assertEqual(pre["steps"][2]["method"], "POST")
        self.assertIn("probe", pre["steps"][0]["note"])

    def test_auth_pre_requests_keep_probe_preamble_and_post_login_get(self):
        adapter = {
            "probe": [
                {"kind": "http_request",
                 "args": {"method": "GET", "path": "/"}},
                {"kind": "http_request",
                 "args": {"method": "GET", "path": "/login.html"}},
            ],
            "actions": [{"name": "authenticate_http_request", "steps": [
                {"kind": "http_request", "args": {
                    "method": "POST", "path": "/login/Auth",
                    "body": "username=admin&password=x"}},
                {"kind": "http_request", "args": {
                    "method": "GET", "path": "/"}},
                {"kind": "http_request", "args": {
                    "method": "POST", "path": "/setWan"}},
            ]}],
        }
        pre = new_firmware_runner._accepted_auth_pre_requests(adapter)
        self.assertEqual([step["path"] for step in pre["steps"]],
                         ["/", "/login.html", "/login/Auth", "/"])
        self.assertEqual(
            [step["method"] for step in pre["steps"]],
            ["GET", "GET", "POST", "GET"])

    def test_wait_port_wins(self):
        adapter = {"actions": [
            {"steps": [{"kind": "http_request",
                        "args": {"host": "10.0.0.1", "port": 8080}}]},
            {"steps": [{"kind": "wait_port",
                        "args": {"host": "192.168.0.1", "port": 80}}]},
        ]}
        self.assertEqual(new_firmware_runner.adapter_host_port(adapter),
                         ("192.168.0.1", 80))

    def test_request_and_cidr_fallbacks(self):
        req = {"actions": [{"steps": [{"kind": "http_request",
                                      "args": {"host": "192.168.1.254"}}]}]}
        self.assertEqual(new_firmware_runner.adapter_host_port(req),
                         ("192.168.1.254", 80))
        cidr = {"actions": [{"steps": [{"kind": "ensure_dummy_interface",
                                       "args": {"cidr": "192.168.0.1/24"}}]}]}
        self.assertEqual(new_firmware_runner.adapter_host_port(cidr),
                         ("192.168.0.1", 80))
        self.assertEqual(new_firmware_runner.adapter_host_port({"actions": []}),
                         ("127.0.0.1", 80))


if __name__ == "__main__":
    unittest.main()

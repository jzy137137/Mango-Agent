import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import auto_loop, dynamic_runner


class TestAutoLoop(unittest.TestCase):
    def test_ensure_endpoint_discovers_when_report_has_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "report.json").write_text(json.dumps(
                {"function": "f", "address": "0x1", "endpoints": []}))
            with mock.patch("mango.dynamic.poc_build.endpoint_for",
                            return_value={}), \
                    mock.patch("mango.dynamic.endpoint_discovery.endpoint_pool",
                               return_value=["/goform/f"]), \
                    mock.patch("mango.dynamic.endpoint_discovery.candidate_paths",
                               return_value=["/goform/f"]), \
                    mock.patch("mango.dynamic.endpoint_discovery.discover_for_folder",
                               return_value={"confirmed": ["/goform/f"]}) as disco:
                out = auto_loop.ensure_endpoint_for_folder(
                    folder, rootfs=tmp, binary="httpd", log=lambda *a: None)
            self.assertTrue(out["needed"])
            self.assertEqual(out["confirmed"], ["/goform/f"])
            self.assertEqual(disco.call_args.kwargs["stop_on_first"], True)
            self.assertEqual(disco.call_args.kwargs["apply"], True)

    def test_oracle_for_dynamic_uses_reachability_and_response(self):
        dynamic = {"results": [{
            "chain_index": 0, "function": "f", "verdict": "dynamic_no_crash",
            "rows": [{"result": {"resp": "Invalid string member value",
                                 "signal": "", "status": "no-crash"}}]}]}
        reach = {"chains": [{"chain_index": 0, "summary": {
            "handler_reached": True, "source_reached": True,
            "sink_wrapper_reached": False}}]}
        item = auto_loop.oracle_for_dynamic(dynamic, reach)[0]
        self.assertEqual(item["verdict"], "invalid_input")
        self.assertFalse(item["valid_for_no_crash"])

        dynamic["results"][0]["rows"][0]["result"]["resp"] = "ok"
        item = auto_loop.oracle_for_dynamic(dynamic, reach)[0]
        self.assertEqual(item["verdict"], "reached_handler_no_sink")

        reach["chains"][0]["summary"]["sink_wrapper_reached"] = True
        item = auto_loop.oracle_for_dynamic(dynamic, reach)[0]
        self.assertEqual(item["verdict"], "reached_sink_no_crash")
        self.assertTrue(item["valid_for_no_crash"])
        item = auto_loop.oracle_for_dynamic(dynamic, reach, {"chains": [{
            "chain_index": 0,
            "input_dependency": {"input_dependent": True},
            "priority": {"score": 0.2}}]})[0]
        self.assertTrue(item["input_dependency"]["input_dependent"])
        self.assertEqual(item["path_priority"]["score"], 0.2)

    def test_parse_exec_ranges_picks_runnable_load(self):
        text = (
            "  LOAD           0x000000 0x00400000 0x00400000 0xe11f4 0xe11f4 R E 0x10000\n"
            "  LOAD           0x0e11f4 0x004f11f4 0x004f11f4 0x01c9c 0x0e908 RW  0x10000\n")
        self.assertEqual(auto_loop.parse_exec_ranges(text),
                         "0x400000..0x4e11f3")

    def test_infer_dfilter_readelf(self):
        fake = mock.Mock(stdout=(
            "  LOAD           0x000000 0x00400000 0x00400000 0xe11f4 0xe11f4 R E 0x10000\n"))
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "httpd"
            binary.write_bytes(b"x")
            with mock.patch.object(auto_loop.subprocess, "run", return_value=fake) as run:
                self.assertEqual(auto_loop.infer_dfilter(str(binary)),
                                 "0x400000..0x4e11f3")
                self.assertEqual(run.call_args.args[0][:2], ["readelf", "-lW"])

    def test_infer_binary_finds_common_httpd(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "bin").mkdir()
            (Path(tmp) / "bin/httpd").write_bytes(b"x")
            self.assertEqual(auto_loop.infer_binary(tmp),
                             str(Path(tmp) / "bin/httpd"))

    def test_runs_environment_and_coverage_and_stops_cfmd(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            cfmd = object()
            start = mock.Mock(return_value=(cfmd, "/tmp/log"))
            stop = mock.Mock()
            coverage = {"schema": "x", "function": "formSetCfm",
                        "positive_chains": [{"chain_index": 3}],
                        "chains": [{"chain_index": 3, "positive": True}]}
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[{"id": "cfmd",
                                                     "preload": "/lib/libnvram_shim.so"}]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.runtime_env, "start_cfmd", start), \
                    mock.patch.object(auto_loop.runtime_env, "stop_process", stop), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder", return_value=coverage) as fb:
                result = auto_loop.run_for_folder(
                    folder, dfilter="0x8000..0xefce0", log=lambda *a: None)
            self.assertEqual(result["status"], "positive")
            self.assertEqual(result["positive_chains"], [{"chain_index": 3}])
            start.assert_called_once()
            stop.assert_called_once_with(cfmd)
            self.assertTrue(fb.call_args.kwargs["include_known_positive"])
            saved = json.loads((folder / "auto-loop.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["status"], "positive")
            self.assertNotIn("QEMU_SET_ENV", __import__("os").environ)

    def test_no_positive_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder",
                                      return_value={"function": "f",
                                                    "positive_chains": [],
                                                    "chains": []}):
                result = auto_loop.run_for_folder(folder, log=lambda *a: None)
            self.assertEqual(result["status"], "no_positive")

    def test_external_service_skips_coverage_feedback(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder") as fb:
                result = auto_loop.run_for_folder(
                    folder, rootfs=tmp, dynamic_kwargs={"external_service": True},
                    log=lambda *a: None)
            fb.assert_not_called()
            self.assertEqual(result["status"], "no_positive")

    def test_disabled_support_profile_is_not_matched_and_is_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env,
                                      "detect_requirements", return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.support_profiles,
                                      "match_profile",
                                      side_effect=AssertionError(
                                          "profile matching must be disabled")):
                result = auto_loop.run_for_folder(
                    folder, rootfs=tmp,
                    dynamic_kwargs={"external_service": True},
                    use_support_profile=False, log=lambda *a: None)
            self.assertIs(result["environment"]["support_profile_enabled"], False)
            self.assertIsNone(result["environment"]["profile"])

    def test_external_service_with_ready_cfmd_socket_does_not_start_cfmd(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            start = mock.Mock(side_effect=AssertionError("must not start cfmd"))
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[{"id": "cfmd",
                                                     "preload": "/lib/libnvram_shim.so",
                                                     "wait_socket": "/var/cfm_socket"}]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.runtime_env, "_is_socket",
                                      return_value=True), \
                    mock.patch.object(auto_loop.runtime_env, "start_cfmd", start):
                result = auto_loop.run_for_folder(
                    folder, rootfs=tmp,
                    dynamic_kwargs={"external_service": True},
                    log=lambda *a: None)
            start.assert_not_called()
            self.assertTrue(
                result["environment"]["cfmd_skipped_external_service"])

    def test_external_service_without_cfmd_socket_starts_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            cfmd = object()
            start = mock.Mock(return_value=(cfmd, "/tmp/log"))
            stop = mock.Mock()
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[{"id": "cfmd",
                                                     "preload": "/lib/libnvram_shim.so",
                                                     "wait_socket": "/var/cfm_socket"}]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.runtime_env, "_is_socket",
                                      return_value=False), \
                    mock.patch.object(auto_loop.runtime_env, "start_cfmd", start), \
                    mock.patch.object(auto_loop.runtime_env, "stop_process", stop):
                result = auto_loop.run_for_folder(
                    folder, rootfs=tmp,
                    dynamic_kwargs={"external_service": True},
                    log=lambda *a: None)
            start.assert_called_once()
            stop.assert_called_once_with(cfmd)
            self.assertTrue(result["environment"]["cfmd_started"])

    def test_run_dynamic_starts_cfmd_first_and_merges_dynamic_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            order = []
            cfmd = object()

            def fake_start(*a, **k):
                order.append("cfmd")
                return cfmd, "/tmp/log"

            def fake_dynamic_run(folder_arg, **kwargs):
                order.append("dynamic")
                doc = {
                    "measurements": {"rootfs": tmp, "host": "192.168.0.1",
                                     "port": 80, "arch": "armel"},
                    "verdicts": {"dynamic_crash": 1},
                    "results": [{"chain_index": 1, "function": "f",
                                 "verdict": "dynamic_crash"}],
                }
                Path(folder_arg, "dynamic.json").write_text(json.dumps(doc))
                return doc

            with mock.patch.object(auto_loop.runtime_env, "ensure_host_address",
                                   return_value=True), \
                    mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[{"id": "cfmd",
                                                     "preload": "/lib/libnvram_shim.so"}]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.runtime_env, "start_cfmd", fake_start), \
                    mock.patch.object(auto_loop.runtime_env, "stop_process"), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder",
                                      return_value={"function": "f",
                                                    "positive_chains": [],
                                                    "chains": []}), \
                    mock.patch.object(dynamic_runner, "run_for_folder",
                                      fake_dynamic_run):
                result = auto_loop.run_for_folder(
                    folder, rootfs=tmp, run_dynamic=True, host="192.168.0.1",
                    log=lambda *a: None,
                    dynamic_kwargs={"bootstrap_path": "/main.html",
                                    "one_shot": True, "max_payloads": 6})
            self.assertEqual(order, ["cfmd", "dynamic"])
            self.assertEqual(result["status"], "positive")
            self.assertEqual(result["positive_chains"][0]["function"], "f")
            self.assertTrue(result["dynamic_ran"])

    def test_env_broken_dynamic_retries_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            calls = []

            def fake_dynamic_run(folder_arg, **kwargs):
                calls.append(1)
                doc = {
                    "measurements": {"rootfs": tmp, "host": "192.168.0.1",
                                     "port": 80, "arch": "armel"},
                    "env_broken": len(calls) == 1,
                    "results": ([] if len(calls) == 1 else [{
                        "chain_index": 0, "function": "f",
                        "verdict": "dynamic_crash"}]),
                }
                Path(folder_arg, "dynamic.json").write_text(json.dumps(doc),
                                                            encoding="utf-8")
                return doc

            with mock.patch.object(auto_loop.runtime_env, "ensure_host_address",
                                   return_value=True), \
                    mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.time, "sleep"), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder",
                                      return_value={"positive_chains": [],
                                                    "chains": []}), \
                    mock.patch.object(dynamic_runner, "run_for_folder",
                                      fake_dynamic_run):
                result = auto_loop.run_for_folder(
                    folder, rootfs=tmp, run_dynamic=True,
                    host="192.168.0.1", log=lambda *a: None)
            self.assertEqual(len(calls), 2)
            self.assertEqual(result["environment"]["env_retries"], 1)
            self.assertEqual(result["status"], "positive")

    def test_positive_first_pass_is_not_overwritten_by_env_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            calls = []

            def fake_dynamic_run(folder_arg, **kwargs):
                calls.append(1)
                doc = {
                    "measurements": {"rootfs": tmp, "host": "127.0.0.1",
                                     "port": 80},
                    "control": {"status": "no-crash"},
                    "verdicts": {"dynamic_crash": 1,
                                 "dynamic_unverified": 1},
                    "results": [
                        {"chain_index": 0, "function": "f",
                         "verdict": "dynamic_crash",
                         "rows": [{"result": {"status": "crash"}}]},
                        {"chain_index": 1, "function": "f",
                         "verdict": "dynamic_unverified",
                         "rows": [{"result": {"status": "no-listener"}}]},
                    ],
                }
                Path(folder_arg, "dynamic.json").write_text(json.dumps(doc))
                return doc

            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env,
                                      "detect_requirements", return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env",
                                      return_value={}), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder") as fb, \
                    mock.patch.object(dynamic_runner, "run_for_folder",
                                      fake_dynamic_run):
                result = auto_loop.run_for_folder(
                    folder, rootfs=tmp, run_dynamic=True,
                    host="127.0.0.1",
                    dynamic_kwargs={"external_service": True},
                    log=lambda *a: None)
            self.assertEqual(len(calls), 1)
            self.assertEqual(result["status"], "positive")
            self.assertTrue(result["environment"]["env_broken_initial"])
            fb.assert_not_called()

    def test_dynamic_needs_env_retry_detects_no_listener(self):
        self.assertTrue(auto_loop._dynamic_needs_env_retry(
            {"control": {"status": "no-listener"}}))
        self.assertTrue(auto_loop._dynamic_needs_env_retry(
            {"results": [{"rows": [{"result": {"status": "no-listener"}}]}]}))
        self.assertTrue(auto_loop._dynamic_needs_env_retry({"env_broken": True}))
        self.assertFalse(auto_loop._dynamic_needs_env_retry(
            {"control": {"status": "no-crash"}, "results": []}))

    def test_cfmd_without_nvram_preload_is_not_started(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "dynamic.json").write_text(json.dumps({
                "measurements": {"rootfs": tmp, "host": "127.0.0.1", "port": 80},
                "results": []}), encoding="utf-8")
            start = mock.Mock(side_effect=AssertionError("must not start cfmd"))
            with mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[{"id": "cfmd", "preload": None}]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env", return_value={}), \
                    mock.patch.object(auto_loop.runtime_env, "start_cfmd", start), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder",
                                      return_value={"positive_chains": [], "chains": []}):
                result = auto_loop.run_for_folder(folder, log=lambda *a: None)
            start.assert_not_called()
            self.assertTrue(result["environment"]["cfmd_skipped_no_preload"])

    def test_service_profile_fills_dynamic_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "bin/httpd").write_bytes(b"x")
            captured = {}
            profile = {
                "name": "ac15-httpd", "arch": "armel",
                "service": {"host": "192.168.0.1", "port": 80,
                            "bootstrap": "/main.html", "binary": "bin/httpd"},
                "dynamic_defaults": {"dfilter": "0x8000..0xefce0",
                                     "timeout": 4.0, "one_shot": True,
                                     "max_payloads": 6, "auth": "admin:1234",
                                     "sink_categories": ["bof", "fmt"]},
            }

            def fake_dyn(folder_arg, **kwargs):
                captured.update(kwargs)
                doc = {"measurements": {"rootfs": str(root),
                                        "host": kwargs.get("host", "127.0.0.1"),
                                        "port": kwargs.get("port", 80)},
                       "results": []}
                Path(folder_arg, "dynamic.json").write_text(json.dumps(doc))
                return doc

            with mock.patch.object(auto_loop.support_profiles, "match_profile",
                                   return_value=(profile, "")), \
                    mock.patch.object(auto_loop.runtime_env, "ensure_host_address",
                                      return_value=True), \
                    mock.patch.object(auto_loop.runtime_env, "ensure_proc_mounts"), \
                    mock.patch.object(auto_loop.runtime_env, "clear_stale_qemu_httpd",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "detect_requirements",
                                      return_value=[]), \
                    mock.patch.object(auto_loop.runtime_env, "qemu_env", return_value={}), \
                    mock.patch.object(dynamic_runner, "run_for_folder", fake_dyn), \
                    mock.patch.object(auto_loop.dynamic_coverage_feedback,
                                      "run_for_folder",
                                      return_value={"positive_chains": [],
                                                    "chains": []}) as cov:
                result = auto_loop.run_for_folder(
                    root, rootfs=root, run_dynamic=True, log=lambda *a: None)
            self.assertEqual(captured["arch"], "armel")
            self.assertEqual(captured["host"], "192.168.0.1")
            self.assertEqual(captured["port"], 80)
            self.assertEqual(captured["bootstrap_path"], "/main.html")
            self.assertEqual(captured["binary"], str(root / "bin/httpd"))
            self.assertEqual(captured["timeout"], 4.0)
            self.assertTrue(captured["one_shot"])
            self.assertEqual(captured["max_payloads"], 6)
            self.assertEqual(captured["auth"], "admin:1234")
            self.assertTrue(captured["cmd"].startswith("touch /tmp/mango_auto_"))
            self.assertTrue(captured["check"].startswith("/tmp/mango_auto_"))
            self.assertEqual(cov.call_args.kwargs["dfilter"], "0x8000..0xefce0")
            self.assertEqual(cov.call_args.kwargs["sink_categories"], ("bof", "fmt"))
            self.assertEqual(result["environment"]["profile"], "ac15-httpd")


if __name__ == "__main__":
    unittest.main()

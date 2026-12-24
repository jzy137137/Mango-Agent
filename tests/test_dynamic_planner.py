import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import dynamic_bof
from mango.dynamic import dynamic_bof_offset
from mango.dynamic import dynamic_planner
from mango.dynamic import dynamic_runner


class TestDynamicPlanner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.folder = self.base / "study"
        self.folder.mkdir()
        self.rootfs = self.base / "rootfs"
        (self.rootfs / "bin").mkdir(parents=True)
        self.binary = self.rootfs / "bin" / "httpd"
        self.binary.write_bytes(b"planner-binary")
        self.sha = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.report = {
            "binary": str(self.binary), "binary_sha256": self.sha,
            "run_id": "run-plan",
            "dynamic_validation": "not_performed",
            "dynamic_queue": [{"chain_index": 0, "function": "formX",
                               "address": "0x1000"}],
        }
        (self.folder / "report.json").write_text(
            json.dumps(self.report, ensure_ascii=False), encoding="utf-8")
        (self.folder / "report.md").write_text(
            "# 静态报告\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def write_report(self, **changes):
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        report.update(changes)
        (self.folder / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    def write_dynamic_crash(self):
        self.write_report(dynamic_validation="performed", dynamic={"runtime": "fake"})
        (self.folder / "dynamic.json").write_text(json.dumps({
            "results": [{
                "chain_index": 0, "function": "formX", "source_param": "x",
                "sink": "strcpy", "sink_category": "bof",
                "verdict": "dynamic_crash",
                "rows": [
                    {"req": {"value": "A" * 64}, "result": {"status": "no-crash"}},
                    {"req": {"value": "A" * 200}, "result": {"status": "crash"}},
                ],
            }],
        }), encoding="utf-8")

    def fake_dyn(self, folder, config, **kwargs):
        self.write_dynamic_crash()
        return {
            "measurements": {"runtime": "fake"}, "counts": {"crash": 1},
            "verdicts": {"dynamic_crash": 1},
            "report_json": str(folder / "dynamic.json"),
            "report_md": str(folder / "dynamic.md"),
        }

    def fake_bof(self, folder, **kwargs):
        self.assertEqual(kwargs["hi"], 200)
        (folder / "bof.json").write_text(json.dumps({
            "schema": "mango-bof/1",
            "results": [{"function": "formX",
                         "result": {"ok": True, "threshold": 128,
                                    "between": [124, 128]}}],
        }), encoding="utf-8")
        return {
            "runtime": "fake",
            "results": [{"function": "formX",
                         "result": {"ok": True, "threshold": 128,
                                    "between": [124, 128]}}],
            "report_json": str(folder / "bof.json"),
            "report_md": str(folder / "bof.md"),
        }

    def fake_offset(self, folder, **kwargs):
        (folder / "bof-offset.json").write_text(json.dumps({
            "schema": "mango-bof-offset/1",
            "results": [{"function": "formX",
                         "verdict": "长度 200 时：PC 被 cyclic 载荷覆盖，偏移 120",
                         "results": [{"length": 200, "offset_pc": 120,
                                      "offset_link": None}]}],
        }), encoding="utf-8")
        return {
            "gdb": "/usr/bin/gdb-multiarch",
            "results": [{"function": "formX",
                         "verdict": "长度 200 时：PC 被 cyclic 载荷覆盖，偏移 120",
                         "results": [{"length": 200, "offset_pc": 120,
                                      "offset_link": None}]}],
            "report_json": str(folder / "bof-offset.json"),
            "report_md": str(folder / "bof-offset.md"),
        }

    def test_decide_sequence(self):
        state = {
            "folder": str(self.folder), "binary": str(self.binary),
            "rootfs": str(self.rootfs), "arch": "armel", "port": 80,
            "host": "192.168.0.1", "bootstrap_path": "/main.html",
            "only": None, "timeout": 8.0, "one_shot": False,
            "retry_on_error": True, "max_payloads": 3, "bof_lo": 32,
            "bof_hi": 8192, "offset_enabled": True, "ready_timeout": 10.0,
            "attempted": set(),
        }
        dynamic_planner._refresh(state)
        self.assertEqual(dynamic_planner.decide(state)["tool"], "dyn")
        self.write_dynamic_crash()
        dynamic_planner._refresh(state)
        action = dynamic_planner.decide(state)
        self.assertEqual(action["tool"], "bof")
        self.assertEqual(action["kwargs"]["hi"], 200)
        (self.folder / "bof.json").write_text(json.dumps({
            "results": [{"result": {"ok": True}}]}), encoding="utf-8")
        dynamic_planner._refresh(state)
        action = dynamic_planner.decide(state)
        self.assertEqual(action["tool"], "bof-offset")
        self.assertEqual(action["kwargs"]["lengths"][0], 200)
        (self.folder / "bof-offset.json").write_text("{}", encoding="utf-8")
        dynamic_planner._refresh(state)
        self.assertIsNone(dynamic_planner.decide(state))

    def test_decide_auto_matches_trigger_recipes_by_handler_and_source(self):
        self.write_report(dynamic_queue=[{
            "chain_index": 7, "function": "soapcgi_main",
            "source_param": "service", "address": "0x1000",
        }])
        state = {"folder": str(self.folder), "attempted": set()}
        dynamic_planner._refresh(state)
        action = dynamic_planner.decide(state)
        self.assertEqual(action["tool"], "dyn")
        self.assertIn("trigger_recipes", action["why"])
        self.assertTrue(action["kwargs"]["use_recipes"])
        hint = action["recipe_hints"][0]
        self.assertEqual(hint["match_reason"], "handler+source")
        self.assertEqual([r["id"] for r in hint["recipes"]],
                         ["dir816l-206-soap-service-cmd"])

    def test_planner_runs_all_steps_in_order(self):
        with patch.object(dynamic_runner, "run_for_folder",
                          side_effect=self.fake_dyn) as dyn, \
                patch.object(dynamic_bof, "run_for_folder",
                             side_effect=self.fake_bof) as bof, \
                patch.object(dynamic_bof_offset, "run_for_folder",
                             side_effect=self.fake_offset) as offset:
            result = dynamic_planner.run_for_folder(
                self.folder, binary=str(self.binary), rootfs=str(self.rootfs),
                host="192.168.0.1", bootstrap_path="/main.html",
                offset=True, log=lambda *_: None)
        self.assertEqual([step["tool"] for step in result["steps"]],
                         ["dyn", "bof", "bof-offset"])
        self.assertTrue(all(step["ok"] for step in result["steps"]))
        self.assertEqual(dyn.call_count, 1)
        self.assertEqual(bof.call_count, 1)
        self.assertEqual(offset.call_count, 1)
        self.assertIn("精确偏移步骤已完成", result["stop_reason"])
        self.assertTrue((self.folder / "planner.json").is_file())
        self.assertTrue((self.folder / "planner.md").is_file())
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["planner"]["schema"], "mango-dynamic-planner/1")
        self.assertIn("MANGO:PLANNER:BEGIN",
                      (self.folder / "report.md").read_text(encoding="utf-8"))

    def test_offset_is_opt_in(self):
        with patch.object(dynamic_runner, "run_for_folder",
                          side_effect=self.fake_dyn), \
                patch.object(dynamic_bof, "run_for_folder",
                             side_effect=self.fake_bof), \
                patch.object(dynamic_bof_offset, "run_for_folder",
                             side_effect=self.fake_offset) as offset:
            result = dynamic_planner.run_for_folder(
                self.folder, binary=str(self.binary), rootfs=str(self.rootfs),
                host="192.168.0.1", bootstrap_path="/main.html",
                offset=False, log=lambda *_: None)
        self.assertEqual([step["tool"] for step in result["steps"]], ["dyn", "bof"])
        self.assertEqual(offset.call_count, 0)
        self.assertIn("未开启精确偏移", result["stop_reason"])

    def test_cli_plan_passes_offset_and_max_steps(self):
        import agent
        fake = {"steps": [], "stop_reason": "no more steps",
                "report_json": "planner.json", "report_md": "planner.md"}
        with tempfile.TemporaryDirectory() as tmp:
            argv = ["agent.py", "plan", tmp, "--offset", "--max-steps", "3"]
            with patch.object(sys, "argv", argv), \
                    patch.object(dynamic_planner, "run_for_folder",
                                 return_value=fake) as run, \
                    redirect_stdout(io.StringIO()):
                agent.main()
        self.assertTrue(run.call_args.kwargs["offset"])
        self.assertEqual(run.call_args.kwargs["max_steps"], 3)


if __name__ == "__main__":
    unittest.main()

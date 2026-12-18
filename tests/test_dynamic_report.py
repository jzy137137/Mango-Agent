import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import dynamic_report


def write(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


class TestDynamicReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        write(self.folder / "report.json", {
            "schema": "firmware-study/1", "binary": "/tmp/rootfs/bin/httpd",
            "binary_sha256": "a" * 64,
        })
        write(self.folder / "health.json", {
            "status": "ok", "health_ok": True, "service_started": True,
            "binary": "/tmp/rootfs/bin/httpd", "binary_sha256": "a" * 64,
            "arch": "mips", "runtime": "chroot+qemu-mips",
            "checks_total": 1, "checks_ok": 1, "resource_count": 0,
            "resource_consistent": 0,
            "profile": {"name": "test-profile", "display": "测试档案",
                        "model": "TEST-MODEL", "program_sha256": "a" * 64},
            "profile_summary": {"name": "test-profile", "model": "TEST-MODEL",
                                "model_binary": "bin/httpd"},
            "observation_ok": True,
            "observation": {
                "title": "管理员登录请求与系统日志", "observation_ok": True,
                "operation": {"method": "POST", "path": "/login.cgi",
                              "status": 200, "bytes": 131, "authenticated": False},
                "log": {"source": "/var/log/messages", "bytes": 151, "lines": 2,
                        "app_lines": 0, "channel": {"ok": True}},
                "result": {"kind": "no_event", "text": "未观察到该操作的记录"},
            },
        })
        (self.folder / "health.html").write_text("<p>health</p>", encoding="utf-8")
        write(self.folder / "dynamic.json", {
            "counts": {"crash": 1, "no-crash": 1, "not-run": 0, "env-broken": 0},
            "chains": 1, "positive": 1, "note": "no-crash 不等于没有漏洞",
            "results": [{"function": "form_test", "endpoint": "/goform/test",
                         "sink": "strcpy", "source_param": "ssid",
                         "verdict": "dynamic_crash"}],
        })
        write(self.folder / "bof.json", {"results": [{
            "function": "form_test", "sink": "strcpy", "source_param": "ssid",
            "result": {"ok": True, "threshold": 100, "between": [97, 100]},
        }]})
        write(self.folder / "bof-offset.json", {"results": [{
            "function": "form_test", "sink": "strcpy", "source_param": "ssid",
            "verdict": "没拿到可控证据", "error": "",
        }]})
        write(self.folder / "planner.json", {
            "steps": [{"step": 1, "tool": "bof", "why": "阈值已命中",
                       "ok": True, "error": ""}],
            "stop_reason": "步骤完成", "note": "确定性 planner",
        })
        write(self.folder / "reachability.json", {
            "schema": "mango-dynamic-reachability/1",
            "counts": {"chains_checked": 1, "rows_checked": 1,
                       "handler_reached_chains": 1,
                       "handler_not_reached_chains": 0,
                       "handler_unknown_chains": 0},
            "chains": [{"function": "form_test", "verdict": "dynamic_no_crash",
                        "summary": {"handler_reached": True,
                                    "source_reached": False,
                                    "sink_wrapper_reached": None,
                                    "status": "reached_handler"}}],
        })
        write(self.folder / "poc-assist.json", {
            "schema": "mango-poc-assist/1",
            "counts": {"candidates_valid": 1, "candidates_verified": 1,
                       "candidates_positive": 0},
            "chains": [{"function": "form_test", "verdict": "dynamic_no_crash",
                        "candidates": [{"param": "ssid", "value": "x",
                                        "verification": {"status": "no-crash"}}]}],
        })
        for name in ("dynamic.md", "bof.md", "bof-offset.md", "planner.md",
                     "poc-assist.md"):
            (self.folder / name).write_text("# detail", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_report_summarizes_all_dynamic_artifacts(self):
        summary = dynamic_report.generate(self.folder)
        out = self.folder / "dynamic-report.html"
        self.assertTrue(out.is_file())
        self.assertTrue((self.folder / "dynamic-report.json").is_file())
        self.assertEqual(summary["schema"], dynamic_report.SCHEMA)
        self.assertTrue(all(summary["present"].values()))
        self.assertEqual(summary["target"]["binary_sha256"], "a" * 64)
        text = out.read_text(encoding="utf-8")
        for expected in ("Mango 动态报告", "服务健康与观察",
                         "no_event", "form_test", "/goform/test",
                         "dynamic_crash", "BOF 阈值", "100",
                         "没拿到可控证据", "确定性 planner",
                         "阈值已命中", "请求可达性", "reached_handler",
                         "LLM PoC 候选", "poc-assist.md",
                         "health.html", "dynamic.md",
                 "planner.md"):
            self.assertIn(expected, text)
        self.assertIn('href="health.html"', text)
        self.assertIn('href="dynamic.md"', text)

    def test_report_works_when_no_dynamic_artifact_exists(self):
        empty = self.folder / "empty"
        empty.mkdir()
        summary = dynamic_report.generate(empty)
        text = (empty / "dynamic-report.html").read_text(encoding="utf-8")
        self.assertIn("尚未执行支持档案观察", text)
        self.assertIn("尚未执行动态验证", text)
        self.assertEqual(summary["status"], "generated")

    def test_health_set_is_summarized_with_subreports(self):
        write(self.folder / "health.json", {
            "schema": "mango-profile-health-set/1", "status": "ok",
            "health_ok": True, "binary": "/tmp/rootfs/bin/httpd",
            "binary_sha256": "a" * 64, "arch": "mips",
            "runtime": "chroot+qemu-mips", "checks_total": 2, "checks_ok": 2,
            "resource_count": 1, "resource_consistent": 1,
            "observation_ok": True,
            "profiles": [{"name": "test-profile", "model": "TEST-MODEL"}],
            "observations": [{
                "id": "obs-test", "title": "测试观察", "kind": "login",
                "profile": "test-profile", "status": "ok",
                "health_ok": True, "observation_ok": True,
                "result_kind": "no_event", "result_text": "未观察到",
                "report_html": "observations/obs-test/health.html",
            }],
            "errors": [],
        })
        dynamic_report.generate(self.folder)
        text = (self.folder / "dynamic-report.html").read_text(encoding="utf-8")
        self.assertIn("登记观察项", text)
        self.assertIn("测试观察", text)
        self.assertIn("no_event", text)
        self.assertIn("observations/obs-test/health.html", text)
        self.assertIn("test-profile", text)


if __name__ == "__main__":
    unittest.main()

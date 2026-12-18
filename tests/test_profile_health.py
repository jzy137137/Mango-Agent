import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mango.dynamic import dynamic_runner
from mango.observation import observation
from mango.observation import profile_health
from mango.observation import support_profiles


class TestProfileHealth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.rootfs = self.base / "rootfs"
        (self.rootfs / "bin").mkdir(parents=True)
        (self.rootfs / "webroot_ro").mkdir()
        (self.rootfs / "bin" / "httpd").write_bytes(b"registered-binary")
        (self.rootfs / "webroot_ro" / "main.html").write_text(
            "<html>Hello main</html>", encoding="utf-8")
        (self.rootfs / "webroot_ro" / "app.js").write_text(
            "console.log(1);\n", encoding="utf-8")
        self.binary = self.rootfs / "bin" / "httpd"
        self.sha = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.folder = self.base / "study"
        self.folder.mkdir()
        (self.folder / "report.json").write_text(json.dumps({
            "binary": str(self.binary), "binary_sha256": self.sha,
            "run_id": "run-1",
        }, ensure_ascii=False), encoding="utf-8")
        (self.folder / "report.md").write_text(
            "# 静态报告\n\n- 静态规则输出。\n", encoding="utf-8")
        self.profile = {
            "schema": 1, "name": "test-device", "version": 1,
            "display": "Test Device", "arch": "armel",
            "firmware": {"model": "Test Model", "binary": "bin/httpd",
                         "elf_sha256": self.sha},
            "service": {"binary": "bin/httpd", "bootstrap": "/main.html"},
            "checks": [
                {"id": "root", "path": "/", "accept_status": [302]},
                {"id": "main", "path": "/main.html", "accept_status": [200],
                 "markers": ["Hello"], "expect_file": "webroot_ro/main.html"},
                {"id": "js", "path": "/app.js", "accept_status": [200],
                 "expect_file": "webroot_ro/app.js"},
            ],
            "log_files": [],
        }

    def tearDown(self):
        self.tmp.cleanup()

    class FakeSession:
        def __init__(self, runtime, port=80, host="127.0.0.1",
                     bootstrap_path=None, capture_log=None, log=None, **kwargs):
            self.host = host
            self.port = port
            self.bootstrap_path = bootstrap_path
            self.capture_log = Path(capture_log) if capture_log else None
            self.cookie = ""
            self.error = ""

        def start(self):
            if self.capture_log:
                self.capture_log.write_text("service boot\n", encoding="utf-8")
            return True

        def stop(self):
            if self.capture_log:
                with self.capture_log.open("a", encoding="utf-8") as stream:
                    stream.write("service stop\n")

    def fake_request(self, session, check, timeout, expected):
        path = check.get("path")
        if path == "/":
            return {"http_status": 302, "body": b"redirect", "resp_len": 8,
                    "truncated": False, "content_length": 8, "elapsed": 0.01,
                    "server": "test", "error": "", "error_kind": ""}
        if path == "/main.html":
            body = (self.rootfs / "webroot_ro" / "main.html").read_bytes()
        elif path == "/app.js":
            body = (self.rootfs / "webroot_ro" / "app.js").read_bytes()
        else:
            body = b""
        return {"http_status": 200, "body": body, "resp_len": len(body),
                "truncated": False, "content_length": len(body), "elapsed": 0.01,
                "server": "test", "error": "", "error_kind": ""}

    def run_health(self, profile=None, pack=None):
        with patch.object(support_profiles, "load_profiles",
                          return_value={"test-device": profile or self.profile}), \
                patch.object(dynamic_runner, "find_runtime",
                             return_value={"label": "fake", "exe": "/bin/true",
                                           "prefix": [], "env": {}, "args": []}), \
                patch.object(dynamic_runner, "ServiceSession", self.FakeSession), \
                patch.object(profile_health, "_request", side_effect=self.fake_request):
            return profile_health.run_for_folder(
                self.folder, profile="test-device", binary=str(self.binary),
                rootfs=str(self.rootfs), arch="armel", host="192.168.0.1",
                bootstrap_path="/main.html", pack=pack, log=lambda *_: None)

    def test_profile_health_checks_and_html_report(self):
        pack = self.base / "health.zip"
        result = self.run_health(pack=str(pack))
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["health_ok"])
        self.assertTrue(result["profile"]["build_verified"])
        self.assertEqual(result["checks_total"], 3)
        self.assertEqual(result["checks_ok"], 3)
        self.assertEqual(result["resource_count"], 2)
        self.assertEqual(result["resource_consistent"], 2)
        self.assertTrue((self.folder / "health.json").is_file())
        self.assertTrue((self.folder / "health.md").is_file())
        self.assertTrue((self.folder / "health.html").is_file())
        html = (self.folder / "health.html").read_text(encoding="utf-8")
        self.assertIn("Test Device", html)
        self.assertIn("main", html)
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["health"]["status"], "ok")
        self.assertIn("MANGO:HEALTH:BEGIN",
                      (self.folder / "report.md").read_text(encoding="utf-8"))
        self.assertTrue(result["pack"]["verified"])
        checked = observation.verify(pack)
        self.assertTrue(checked["ok"])
        self.assertEqual(checked["manifest"]["run_id"], "run-1")

    def test_failed_check_marks_degraded(self):
        profile = dict(self.profile)
        profile["checks"] = [{"id": "main", "path": "/main.html",
                              "accept_status": [404],
                              "markers": ["Missing Marker"]}]
        result = self.run_health(profile=profile)
        self.assertEqual(result["status"], "degraded")
        self.assertFalse(result["health_ok"])
        self.assertEqual(result["checks_ok"], 0)

    def test_unmatched_profile_produces_report_not_service_run(self):
        mismatched = dict(self.profile)
        mismatched["firmware"] = dict(self.profile["firmware"],
                                      elf_sha256="0" * 64)
        result = self.run_health(profile=mismatched)
        self.assertEqual(result["status"], "profile-unavailable")
        self.assertFalse(result["service_started"])
        self.assertTrue((self.folder / "health.html").is_file())
        self.assertIn("不匹配", " ".join(result["errors"]))

    def test_login_log_observation_is_attached(self):
        profile = dict(self.profile)
        profile["auth"] = {
            "path": "/login.cgi", "username": "admin",
            "password": "{probe}", "success_marker": "index.asp",
        }
        profile["collect"] = {"files": ["var/log/messages"]}
        observation_def = {
            "id": "obs-test-login", "profile": "test-device",
            "operation": {"kind": "login", "path": "/login.cgi"},
            "log": {"source": "/var/log/messages"},
        }
        calls = []

        class FakeObserver:
            def __init__(self, rootfs, profile_, arch, definition, timeout=8.0):
                self.errors = []
                self.observation_def = definition
                calls.append("init")

            def prepare(self):
                calls.append("prepare")

            def login(self, host, port):
                calls.append(("login", host, port))

            def finish(self):
                calls.append("finish")
                return {
                    "id": "obs-test-login", "title": "测试登录与日志",
                    "profile": "test-device", "observation_ok": True,
                    "operation": {
                        "kind": "login", "path": "/login.cgi",
                        "requested": True, "confirmed": True,
                        "authenticated": False, "status": 200, "bytes": 12,
                        "success_marker": "index.asp",
                        "success_marker_found": False,
                        "basis": "收到 HTTP 200；响应里没有成功标记 index.asp。",
                        "error": None,
                    },
                    "log": {
                        "source": "/var/log/messages", "bytes": 10, "lines": 1,
                        "app_lines": 0,
                        "window": {"start": 0, "end": 10, "lines": 0,
                                   "complete": True},
                        "window_text": "本次运行内",
                        "channel": {"configured": True, "ok": True,
                                    "pre": True, "post": True},
                        "collector": {"binary": "sbin/syslogd",
                                      "cmd": "sbin/syslogd", "exit": 0},
                        "evidence_lines": ["test redacted log line"],
                        "evidence_redacted": True,
                    },
                    "result": {
                        "kind": "no_event",
                        "text": "本次在 /var/log/messages 未观察到该操作的记录",
                        "related_events": 0, "events": [], "app_lines": 0,
                    },
                    "related_events": 0, "coverage": "", "errors": [],
                }

            def stop(self):
                calls.append("stop")

        with patch.object(support_profiles, "load_profiles",
                          return_value={"test-device": profile}), \
                patch.object(dynamic_runner, "find_runtime",
                             return_value={"label": "fake", "exe": "/bin/true",
                                           "prefix": [], "env": {}, "args": []}), \
                patch.object(dynamic_runner, "ServiceSession", self.FakeSession), \
                patch.object(profile_health, "_request",
                             side_effect=self.fake_request), \
                patch.object(profile_health.login_observe,
                             "find_login_observation",
                             return_value=observation_def), \
                patch.object(profile_health.login_observe,
                             "LoginLogObserver", FakeObserver):
            result = profile_health.run_for_folder(
                self.folder, profile="test-device", binary=str(self.binary),
                rootfs=str(self.rootfs), arch="armel", host="192.168.0.1",
                log=lambda *_: None)
        self.assertTrue(result["observation_ok"])
        self.assertEqual(result["observation"]["result"]["kind"], "no_event")
        self.assertEqual(calls[0:2], ["init", "prepare"])
        self.assertEqual(calls[2], ("login", "192.168.0.1", 80))
        self.assertEqual(calls[3:], ["finish", "stop"])
        html = (self.folder / "health.html").read_text(encoding="utf-8")
        self.assertIn("登录与系统日志观察", html)
        self.assertIn("no_event", html)
        self.assertIn("日志证据（已脱敏）", html)
        self.assertIn("test redacted log line", html)
        report = json.loads(
            (self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertTrue(report["health"]["observation_ok"])
        self.assertEqual(report["health"]["observation"]["result"]["kind"],
                         "no_event")

    def test_auto_profile_uses_registered_variant_before_fallback(self):
        variant = json.loads(json.dumps(self.profile))
        variant["name"] = "test-variant"
        variant["variant"] = True
        profiles = {"test-device": self.profile, "test-variant": variant}
        with patch.object(support_profiles, "load_profiles",
                          return_value=profiles), \
                patch.object(profile_health.observation_registry,
                             "resolve_profile", return_value="test-variant"), \
                patch.object(dynamic_runner, "find_runtime",
                             return_value={"label": "fake", "exe": "/bin/true",
                                           "prefix": [], "env": {}, "args": []}), \
                patch.object(dynamic_runner, "ServiceSession", self.FakeSession), \
                patch.object(profile_health, "_request",
                             side_effect=self.fake_request):
            result = profile_health.run_for_folder(
                self.folder, profile="auto", binary=str(self.binary),
                rootfs=str(self.rootfs), arch="armel", host="192.168.0.1",
                log=lambda *_: None)
        self.assertEqual(result["profile"]["name"], "test-variant")
        self.assertEqual(result["status"], "ok")

    def test_agent_observe_cli_passes_profile(self):
        import agent
        from mango.observation import dynamic_observe
        fake = {
            "status": "ok", "service_started": True, "health_ok": True,
            "profile": {"name": "test-device"}, "checks_ok": 1, "checks_total": 1,
            "resource_count": 0, "resource_consistent": 0,
            "resource_mismatch": 0, "log_files": [], "errors": [],
            "report_json": "health.json", "report_md": "health.md",
            "report_html": "health.html", "pack": None,
        }
        argv = ["agent.py", "observe", str(self.folder),
                "--profile", "ac15-httpd", "--host", "192.168.0.1"]
        with patch.object(sys, "argv", argv), \
                patch.object(dynamic_observe, "run_for_folder",
                             return_value=fake) as observe, \
                redirect_stdout(io.StringIO()):
            agent.main()
        self.assertEqual(observe.call_args.kwargs["profile"], "ac15-httpd")
        self.assertEqual(observe.call_args.kwargs["host"], "192.168.0.1")


if __name__ == "__main__":
    unittest.main()

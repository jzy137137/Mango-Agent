import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from mango.observation import observation


def sample_health():
    root = "/home/vm/rootfs"
    binary = root + "/sbin/httpd"
    return {
        "schema": "mango-profile-health/1", "status": "ok",
        "health_ok": True, "service_started": True,
        "binary": binary, "binary_sha256": "a" * 64,
        "rootfs": root, "arch": "mips", "runtime": "chroot+qemu-mips",
        "host": "127.0.0.1", "port": 80, "timeout": 8.0,
        "bootstrap_path": None, "generated_at_text": "2026-12-18 16:00:00",
        "checks_total": 1, "checks_ok": 1, "resource_count": 0,
        "resource_consistent": 0, "resource_mismatch": 0,
        "checks": [{
            "id": "web.login", "ok": True, "method": "GET",
            "path": "/", "http_status": 200, "resp_len": 131,
            "page_outcome": "login_page", "markers_found": [],
        }],
        "profile": {
            "name": "dir615c2-login", "version": 2,
            "display": "D-Link DIR-615 C2（登录请求 + 系统日志采集）",
            "model": "DIR-615C2", "arch": "mips",
            "program_sha256": "a" * 64, "expected_sha256": "a" * 64,
            "profile_digest": "b" * 64, "build_verified": True,
            "binary": binary,
        },
        "profile_summary": {
            "name": "dir615c2-login", "display": "D-Link DIR-615 C2",
            "model": "DIR-615C2", "model_binary": "sbin/httpd",
            "profile_digest": "b" * 64,
        },
        "prep": [{"path": "/var", "action": "mkdir", "replaced_file": True}],
        "observation": {
            "id": "obs-dir615c2-login", "title": "管理员登录请求与系统日志",
            "observation_ok": True,
            "operation": {"status": 200, "authenticated": False, "bytes": 131},
            "log": {
                "source": "/var/log/messages", "bytes": 151, "lines": 2,
                "app_lines": 0,
                "channel": {"ok": True, "pre": True, "post": True},
                "evidence_lines": [
                    f"login_pass=MANGO-ABCDEF012345 {root}/sbin/httpd "
                    "probe=MANGO-ABCDEF012345",
                    "post-check ok",
                ],
            },
            "result": {"kind": "no_event", "text": "本次未观察到该操作的记录"},
            "related_events": 0,
        },
        "observation_ok": True,
        "service_log": root + "/tmp/service.log",
        "service_log_size": 5,
        "service_log_tail": f"{binary}: error password=hunter2 /home/vm/rootfs",
        "report_json": root + "/study/health.json",
        "report_md": root + "/study/health.md",
        "report_html": root + "/study/health.html",
        "errors": [f"failed at {binary}"],
        "log_files": [{
            "path": "/var/log/messages", "exists": True, "changed": True,
            "size_before": 0, "size_after": 151,
            "tail": "password=tailsecret /home/vm/rootfs/sbin/httpd",
        }],
    }


class TestObservationShare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root / "study"
        self.source.mkdir()
        self.health = sample_health()
        (self.source / "health.json").write_text(
            json.dumps(self.health, ensure_ascii=False), encoding="utf-8")
        (self.source / "health.html").write_text(
            "<p>/home/vm/rootfs raw</p>", encoding="utf-8")
        (self.source / "health.md").write_text(
            "/home/vm/rootfs raw", encoding="utf-8")
        (self.source / "health-service.log").write_text(
            "raw service log", encoding="utf-8")
        self.output = self.root / "share.zip"

    def tearDown(self):
        self.tmp.cleanup()

    def test_share_zip_is_sanitized_and_contains_evidence(self):
        summary = observation.share(self.source, self.output)
        self.assertTrue(self.output.is_file())
        self.assertNotIn("/home/vm/rootfs", json.dumps(summary))
        with zipfile.ZipFile(self.output) as archive:
            names = set(archive.namelist())
            self.assertIn("health.html", names)
            self.assertIn("health.json", names)
            self.assertIn("health.md", names)
            self.assertIn("README.md", names)
            self.assertIn("manifest.json", names)
            self.assertIn("login-evidence.log", names)
            self.assertNotIn("health-service.log", names)
            exported = json.loads(archive.read("health.json").decode("utf-8"))
            self.assertNotIn("rootfs", exported)
            self.assertNotIn("service_log", exported)
            self.assertEqual(exported["binary"], "sbin/httpd")
            self.assertEqual(exported["profile"]["binary"], "sbin/httpd")
            self.assertEqual(exported["service_log_tail"],
                             "〈服务 stderr 日志未包含在分享包〉")
            self.assertNotIn("/home/vm/rootfs", json.dumps(exported))
            self.assertNotIn("hunter2", json.dumps(exported, ensure_ascii=False))
            self.assertNotIn("tailsecret",
                             json.dumps(exported, ensure_ascii=False))
            self.assertNotIn("MANGO-ABCDEF012345",
                             json.dumps(exported, ensure_ascii=False))
            html_text = archive.read("health.html").decode("utf-8")
            self.assertNotIn("/home/vm/rootfs", html_text)
            self.assertNotIn("hunter2", html_text)
            self.assertIn("日志证据（已脱敏）", html_text)
            evidence = archive.read("login-evidence.log").decode("utf-8")
            self.assertNotIn("MANGO-ABCDEF012345", evidence)
            self.assertNotIn("hunter2", evidence)
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            self.assertEqual(manifest["schema"], observation.SHARE_SCHEMA)
            self.assertEqual(summary["bundle_id"], manifest["bundle_id"])
            self.assertNotIn("/home/vm/rootfs", json.dumps(manifest))
            self.assertNotIn("health-service.log", names)

    def test_share_finds_nested_output_and_requires_health_json(self):
        nested = self.root / "out"
        nested.mkdir()
        (nested / "health.json").write_text(
            json.dumps(self.health, ensure_ascii=False), encoding="utf-8")
        summary = observation.share(nested, self.root / "nested.zip")
        self.assertEqual(summary["status"], "shared")
        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaises(ValueError):
            observation.share(empty, self.root / "missing.zip")


if __name__ == "__main__":
    unittest.main()

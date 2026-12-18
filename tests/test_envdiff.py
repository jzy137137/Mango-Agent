import copy
import json
import tempfile
import unittest
from pathlib import Path

from mango.observation import envdiff


def sample_health():
    sha = "a" * 64
    return {
        "schema": "mango-profile-health/1", "status": "ok",
        "health_ok": True, "service_started": True,
        "binary_sha256": sha, "arch": "mips", "runtime": "chroot+qemu-mips",
        "host": "127.0.0.1", "port": 80,
        "checks_total": 1, "checks_ok": 1,
        "checks": [{"id": "web.login", "ok": True}],
        "resource_count": 0, "resource_consistent": 0,
        "profile": {
            "name": "dir615c2-login", "version": 2,
            "program_sha256": sha, "expected_sha256": sha,
            "profile_digest": "b" * 64, "build_verified": True,
        },
        "prep": [{"path": "/var", "action": "mkdir", "replaced_file": True},
                 {"path": "/var/etc/nvram.conf", "action": "copy"}],
        "observation": {
            "id": "obs-dir615c2-login", "title": "管理员登录请求与系统日志",
            "observation_ok": True,
            "operation": {"status": 200, "authenticated": False, "bytes": 131},
            "log": {
                "source": "/var/log/messages", "bytes": 151, "lines": 2,
                "app_lines": 0,
                "channel": {"ok": True, "pre": True, "post": True},
            },
            "result": {"kind": "no_event", "text": "本次未观察到该操作的记录"},
            "related_events": 0,
        },
    }


class TestEnvDiff(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.a = self.base / "a"
        self.b = self.base / "b"
        for folder in (self.a, self.b):
            folder.mkdir()
            (folder / "health.json").write_text(
                json.dumps(sample_health(), ensure_ascii=False), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, folder, health):
        (folder / "health.json").write_text(
            json.dumps(health, ensure_ascii=False), encoding="utf-8")

    def test_same_conditions_are_a_verified_baseline(self):
        result = envdiff.compare(self.a, self.b)
        self.assertEqual(result["status"], "same_verified")
        self.assertTrue(result["same_input"])
        self.assertTrue(result["same_outcome"])
        self.assertIn("可作为该构建的回归基线", " ".join(result["notes"]))

    def test_different_program_or_prep_is_conditions_differ(self):
        other = sample_health()
        other["binary_sha256"] = "c" * 64
        other["profile"]["program_sha256"] = "c" * 64
        other["prep"][0]["replaced_file"] = False
        self.write(self.b, other)
        result = envdiff.compare(self.a, self.b)
        self.assertEqual(result["status"], "conditions_differ")
        self.assertIn("程序摘要", result["differences"])
        self.assertIn("环境准备", " ".join(result["differences"]))
        self.assertTrue(any(not row["same"] for row in result["prep_rows"]))

    def test_missing_health_is_unknown_conditions(self):
        (self.b / "health.json").unlink()
        result = envdiff.compare(self.a, self.b)
        self.assertEqual(result["status"], "unknown_conditions")
        self.assertTrue(any("B 侧" in item for item in result["missing"]))
        self.assertIn("关键条件缺失", result["status_text"])

    def test_same_conditions_with_changed_observation_is_noted(self):
        other = sample_health()
        other["observation"]["observation_ok"] = False
        other["observation"]["result"]["kind"] = "channel_unverified"
        self.write(self.b, other)
        result = envdiff.compare(self.a, self.b)
        self.assertEqual(result["status"], "same_verified")
        self.assertFalse(result["same_outcome"])
        self.assertIn("条件相同但观察结果不同", " ".join(result["notes"]))

    def test_report_json_health_is_readable_and_markdown_has_sections(self):
        payload = sample_health()
        report = {"schema": "firmware-study/1", "health": payload}
        folder = self.base / "report-only"
        folder.mkdir()
        (folder / "report.json").write_text(
            json.dumps(report, ensure_ascii=False), encoding="utf-8")
        result = envdiff.compare(self.a, folder)
        self.assertEqual(result["status"], "same_verified")
        text = envdiff.markdown(result)
        self.assertIn("## 一、输入与档案", text)
        self.assertIn("## 二、环境准备", text)
        self.assertIn("## 三、观察结果", text)
        self.assertIn("no_event", text)


if __name__ == "__main__":
    unittest.main()

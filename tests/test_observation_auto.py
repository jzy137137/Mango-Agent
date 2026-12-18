import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.observation import observation_auto
from mango.observation import profile_health


class TestObservationAuto(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name) / "study"
        self.folder.mkdir()
        (self.folder / "report.json").write_text(
            json.dumps({"schema": "firmware-study/1"}), encoding="utf-8")
        self.targets = [
            {"profile": "p-login", "observations": [{
                "id": "obs-login", "title": "登录与日志", "profile": "p-login",
                "operation": {"kind": "login"}, "log": {"source": "/var/log/messages"},
            }]},
            {"profile": "p-res", "observations": [
                {"id": "obs-root", "title": "根路径资源", "profile": "p-res"},
                {"id": "obs-css", "title": "CSS 资源", "profile": "p-res"},
            ]},
        ]
        self.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def fake_run(self, folder, **kwargs):
        self.calls.append((Path(folder), kwargs.get("profile"),
                           kwargs.get("observation_id")))
        obs_id = kwargs.get("observation_id")
        result = {
            "schema": "mango-profile-health/1", "status": "ok",
            "health_ok": True, "service_started": True,
            "binary": "/rootfs/bin/httpd", "binary_sha256": "a" * 64,
            "arch": "mips", "runtime": "chroot+qemu-mips",
            "profile": {"name": kwargs["profile"], "profile_digest": "b" * 64},
            "profile_summary": {"name": kwargs["profile"],
                                "model_binary": "bin/httpd"},
            "checks": [{"id": "c1", "ok": True}],
            "checks_total": 1, "checks_ok": 1,
            "resource_count": 0, "resource_consistent": 0,
            "resource_mismatch": 0, "observation_ok": True,
            "observation": {
                "id": obs_id, "title": "登录与日志", "observation_ok": True,
                "result": {"kind": "no_event", "text": "未观察到"},
            } if obs_id == "obs-login" else None,
            "errors": [],
        }
        folder.mkdir(parents=True, exist_ok=True)
        result["report_json"] = str(folder / "health.json")
        result["report_md"] = str(folder / "health.md")
        result["report_html"] = str(folder / "health.html")
        (folder / "health.json").write_text(
            json.dumps(result, ensure_ascii=False), encoding="utf-8")
        (folder / "health.md").write_text("# sub", encoding="utf-8")
        (folder / "health.html").write_text("<p>sub</p>", encoding="utf-8")
        return result

    def test_runs_each_observation_and_writes_set_index(self):
        with patch.object(profile_health, "run_for_folder",
                          side_effect=self.fake_run):
            result = observation_auto.run_for_folder(
                self.folder, targets=self.targets, rootfs="/rootfs",
                binary="/rootfs/bin/httpd", arch="mips", log=lambda *_: None)
        self.assertEqual(result["schema"], observation_auto.SCHEMA)
        self.assertEqual(len(self.calls), 3)
        self.assertEqual([call[2] for call in self.calls],
                         ["obs-login", "obs-root", "obs-css"])
        self.assertEqual([call[1] for call in self.calls],
                         ["p-login", "p-res", "p-res"])
        self.assertEqual(len(result["observations"]), 3)
        self.assertEqual(result["checks_total"], 3)
        self.assertEqual(result["checks_ok"], 3)
        self.assertTrue(result["health_ok"])
        self.assertTrue(result["observation_ok"])
        health = json.loads((self.folder / "health.json").read_text(encoding="utf-8"))
        self.assertEqual(health["schema"], observation_auto.SCHEMA)
        self.assertEqual(health["observations"][0]["result_kind"], "no_event")
        self.assertTrue((self.folder / "health.html").is_file())
        self.assertTrue((self.folder / "health.md").is_file())
        html_text = (self.folder / "health.html").read_text(encoding="utf-8")
        self.assertIn("obs-login", html_text)
        self.assertIn("observations/obs-login/health.html", html_text)
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["health"]["schema"], observation_auto.SCHEMA)
        self.assertEqual(len(report["health"]["observations"]), 3)
        for item in result["observations"]:
            self.assertTrue((self.folder / item["report_html"]).is_file())

    def test_a_failed_observation_does_not_hide_other_results(self):
        original = self.fake_run

        def fake(folder, **kwargs):
            if kwargs.get("observation_id") == "obs-root":
                raise RuntimeError("boom")
            return original(folder, **kwargs)

        with patch.object(profile_health, "run_for_folder", side_effect=fake):
            result = observation_auto.run_for_folder(
                self.folder, targets=self.targets, rootfs="/rootfs",
                log=lambda *_: None)
        self.assertEqual(len(result["observations"]), 3)
        self.assertFalse(result["health_ok"])
        self.assertEqual(result["status"], "degraded")
        self.assertTrue(any("boom" in item for item in result["errors"]))
        self.assertEqual(result["observations"][1]["status"], "error")

    def test_two_log_observations_use_distinct_log_sources(self):
        targets = [{"profile": "p-login", "observations": [
            {"id": "obs-messages", "title": "messages 日志", "profile": "p-login",
             "operation": {"kind": "login"},
             "log": {"source": "/var/log/messages"}},
            {"id": "obs-auth", "title": "auth 日志", "profile": "p-login",
             "operation": {"kind": "login"},
             "log": {"source": "/var/log/auth.log"}},
        ]}]
        with patch.object(profile_health, "run_for_folder",
                          side_effect=self.fake_run):
            result = observation_auto.run_for_folder(
                self.folder, targets=targets, rootfs="/rootfs",
                log=lambda *_: None)
        self.assertEqual([call[2] for call in self.calls],
                         ["obs-messages", "obs-auth"])
        self.assertEqual(len(result["observations"]), 2)

    def test_profile_auto_delegates_when_several_observations_match(self):
        rootfs = Path(self.tmp.name) / "rootfs"
        binary = rootfs / "bin" / "httpd"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"target")
        with patch.object(profile_health.support_profiles, "load_profiles",
                          return_value={}), \
                patch.object(profile_health.observation_registry,
                             "resolve_targets", return_value=self.targets), \
                patch.object(observation_auto, "run_for_folder",
                             return_value={"schema": observation_auto.SCHEMA,
                                           "dispatched": True}) as delegated:
            result = profile_health.run_for_folder(
                self.folder, profile="auto", rootfs=str(rootfs),
                binary=str(binary), arch="mips", log=lambda *_: None)
        self.assertTrue(result["dispatched"])
        delegated.assert_called_once()
        self.assertEqual(len(delegated.call_args.kwargs["targets"]), 2)


if __name__ == "__main__":
    unittest.main()

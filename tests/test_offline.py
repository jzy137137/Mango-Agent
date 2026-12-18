import hashlib
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.observation import offline
from mango.observation import offline_runner
from mango.observation import observation_registry
from mango.observation import support_profiles


class TestOfflineBundle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.rootfs = self.base / "rootfs"
        (self.rootfs / "bin").mkdir(parents=True)
        (self.rootfs / "proc").mkdir()
        (self.rootfs / "sys").mkdir()
        (self.rootfs / "bin" / "httpd").write_bytes(b"offline-binary")
        (self.rootfs / "proc" / "mounted").write_text("should not be packed",
                                                       encoding="utf-8")
        self.sha = hashlib.sha256(b"offline-binary").hexdigest()
        self.folder = self.base / "study"
        self.folder.mkdir()
        (self.folder / "report.json").write_text(json.dumps({
            "binary": str(self.rootfs / "bin" / "httpd"),
            "binary_sha256": self.sha, "run_id": "run-offline",
        }, ensure_ascii=False), encoding="utf-8")
        (self.folder / "report.md").write_text("# 静态报告\n", encoding="utf-8")
        self.profile = {
            "schema": 1, "name": "fake-httpd", "version": 1,
            "display": "Fake Device", "arch": "armel",
            "firmware": {"model": "Fake", "binary": "bin/httpd",
                         "elf_sha256": self.sha},
            "service": {"binary": "bin/httpd", "host": "192.0.2.1",
                        "port": 8080, "bootstrap": "/main.html"},
            "checks": [], "log_files": [],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def make_pack(self):
        with patch.object(support_profiles, "load_profiles",
                          return_value={"fake-httpd": self.profile}):
            return offline.pack_bundle(
                self.folder, profile_name="fake-httpd", rootfs=str(self.rootfs),
                output=str(self.base / "bundle.tar.gz"), log=lambda *_: None)

    def test_auto_pack_uses_registered_observation_variant(self):
        variant = json.loads(json.dumps(self.profile))
        variant["name"] = "fake-variant"
        variant["variant"] = True
        observations = [{"id": "obs-fake", "profile": "fake-variant",
                         "sha256": self.sha}]
        with patch.object(support_profiles, "load_profiles",
                          return_value={"fake-httpd": self.profile,
                                        "fake-variant": variant}), \
                patch.object(observation_registry, "load_observations",
                             return_value=observations):
            context = offline._profile_context(
                self.folder, {}, "auto", None, str(self.rootfs), None)
        self.assertEqual(context["profile_name"], "fake-variant")
        self.assertEqual(context["binary_sha256"], self.sha)

    def test_pack_and_attach_roundtrip(self):
        summary = self.make_pack()
        export = json.loads(Path(summary["export_record"]).read_text(encoding="utf-8"))
        self.assertEqual(sorted(summary["modules"]), summary["modules"])
        self.assertIn("profile_health", summary["modules"])
        for module in ("observation_registry", "observation_auto",
                       "dynamic_report", "redaction"):
            self.assertIn(module, summary["modules"])
        # Verify the bundled manifest without needing a Linux VM.
        with tarfile.open(summary["bundle"]) as archive:
            names = archive.getnames()
            self.assertTrue(any(name.endswith("/run.sh") for name in names))
            self.assertTrue(any(name.endswith("/runner/mango/observation/profile_health.py")
                                for name in names))
            self.assertTrue(any(
                name.endswith("/runner/mango/observation/observation_registry.py")
                for name in names))
            self.assertTrue(any(
                name.endswith("/runner/data/observations/dir615c2-login.json")
                for name in names))
            self.assertFalse(any(name.endswith("proc/mounted") for name in names))
            run_member = next(member for member in archive.getmembers()
                              if member.name.endswith("/run.sh"))
            run_sh = archive.extractfile(run_member).read()
            self.assertNotIn(b"\r\n", run_sh)
            bundle_dir = self.base / "unpacked"
            archive.extractall(bundle_dir, filter="data")
        extracted_bundle = bundle_dir / summary["bundle_id"]
        manifest, task = offline_runner._verify_bundle(extracted_bundle)
        self.assertEqual(task["host"], "192.0.2.1")
        self.assertEqual(manifest["profile"], "fake-httpd")

        # Simulate a result tar returned by a VM.
        result_dir = self.base / "result"
        files_dir = result_dir / "files"
        files_dir.mkdir(parents=True)
        health = {
            "schema": "mango-profile-health/1", "status": "ok",
            "health_ok": True, "service_started": True,
            "checks": [{"id": "main", "ok": True}], "checks_total": 1,
            "checks_ok": 1, "resource_count": 0, "resource_consistent": 0,
            "resource_mismatch": 0,
            "profile": {"name": "fake-httpd", "display": "Fake Device",
                        "build_verified": True},
        }
        (files_dir / "health.json").write_text(
            json.dumps(health, ensure_ascii=False), encoding="utf-8")
        (files_dir / "health.md").write_text("# health\n", encoding="utf-8")
        (files_dir / "health.html").write_text("<html>health</html>",
                                               encoding="utf-8")
        result_files = []
        for path in sorted(files_dir.iterdir()):
            result_files.append({"name": f"files/{path.name}",
                                 "sha256": offline._sha256_path(path),
                                 "size": path.stat().st_size})
        (result_dir / "manifest.json").write_text(json.dumps({
            "schema": offline.RESULT_SCHEMA, "bundle_id": summary["bundle_id"],
            "run_id": "run-offline", "profile": "fake-httpd",
            "task_sha256": export["task_sha256"], "status": "ok",
            "health_ok": True, "checks_ok": 1, "checks_total": 1,
            "files": result_files,
        }), encoding="utf-8")
        result_pack = self.base / "result.tar.gz"
        with tarfile.open(result_pack, "w:gz") as archive:
            for path in sorted(result_dir.rglob("*")):
                archive.add(path, arcname=path.relative_to(result_dir).as_posix())

        attached = offline.attach_result(self.folder, result_pack,
                                         log=lambda *_: None)
        self.assertEqual(attached["status"], "attached")
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["health"]["status"], "ok")
        self.assertEqual(report["offline"]["bundle_id"], summary["bundle_id"])
        self.assertTrue((self.folder / "health.html").is_file())
        self.assertIn("MANGO:HEALTH:BEGIN",
                      (self.folder / "report.md").read_text(encoding="utf-8"))
        self.assertTrue((self.folder / "offline" / "exports" /
                         f"{summary['bundle_id']}.json").is_file())

    def test_attach_rejects_task_hash_mismatch(self):
        summary = self.make_pack()
        export = json.loads(Path(summary["export_record"]).read_text(encoding="utf-8"))
        result_dir = self.base / "result"
        files_dir = result_dir / "files"
        files_dir.mkdir(parents=True)
        (files_dir / "health.json").write_text("{}", encoding="utf-8")
        (result_dir / "manifest.json").write_text(json.dumps({
            "schema": offline.RESULT_SCHEMA, "bundle_id": summary["bundle_id"],
            "run_id": "run-offline", "profile": "fake-httpd",
            "task_sha256": "0" * 64, "files": [{
                "name": "files/health.json",
                "sha256": offline._sha256_path(files_dir / "health.json"),
                "size": 2,
            }],
        }), encoding="utf-8")
        result_pack = self.base / "bad-result.tar.gz"
        with tarfile.open(result_pack, "w:gz") as archive:
            for path in sorted(result_dir.rglob("*")):
                archive.add(path, arcname=path.relative_to(result_dir).as_posix())
        with self.assertRaisesRegex(ValueError, "task 摘要"):
            offline.attach_result(self.folder, result_pack, log=lambda *_: None)
        self.assertFalse((self.folder / "health.html").exists())


if __name__ == "__main__":
    unittest.main()

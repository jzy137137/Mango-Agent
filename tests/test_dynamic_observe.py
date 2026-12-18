import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mango.observation import dynamic_observe
from mango.dynamic import dynamic_runner
from mango.observation import observation


class TestDynamicObserve(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.rootfs = self.base / "rootfs"
        webroot = self.rootfs / "webroot_ro"
        (webroot / "js").mkdir(parents=True)
        (webroot / "css").mkdir()
        (webroot / "index.html").write_text("<html>index</html>", encoding="utf-8")
        (webroot / "js" / "app.js").write_text("console.log('x');\n", encoding="utf-8")
        (webroot / "css" / "style.css").write_text("body{color:red}\n", encoding="utf-8")
        (self.rootfs / "var" / "log").mkdir(parents=True)
        (self.rootfs / "var" / "log" / "messages").write_text("boot\n", encoding="utf-8")
        self.folder = self.base / "study"
        self.folder.mkdir()
        self.binary = self.base / "httpd"
        self.binary.write_bytes(b"not-an-elf-but-observation-does-not-care")
        self.digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_discover_resources_maps_webroot(self):
        resources = dynamic_observe.discover_resources(self.rootfs, limit=10)
        by_url = {item["url"]: item for item in resources}
        self.assertIn("/index.html", by_url)
        self.assertIn("/js/app.js", by_url)
        self.assertIn("/css/style.css", by_url)
        self.assertEqual(by_url["/js/app.js"]["file"], "webroot_ro/js/app.js")
        explicit = dynamic_observe.discover_resources(
            self.rootfs, requested=["js/app.js"])
        self.assertEqual(explicit[0]["url"], "/js/app.js")
        self.assertIsNotNone(explicit[0]["expected_sha256"])

    def test_resource_result_mismatch_and_unmapped(self):
        definition = {"url": "/a.js", "expected_sha256": "0" * 64,
                      "expected_size": 3, "file": "x"}
        result = dynamic_observe._resource_result(
            definition, {"http_status": 200, "body": b"abc", "truncated": False})
        self.assertEqual(result["status"], "mismatch")
        result = dynamic_observe._resource_result(
            {"url": "/b", "expected_sha256": None, "expected_size": None},
            {"http_status": 200, "body": b"abc", "truncated": False})
        self.assertEqual(result["status"], "unmapped")

    def test_observe_folder_with_fake_service_and_pack(self):
        report = {"binary": str(self.binary), "binary_sha256": self.digest,
                  "run_id": "run-1"}
        (self.folder / "report.json").write_text(
            json.dumps(report, ensure_ascii=False), encoding="utf-8")
        (self.folder / "report.md").write_text("# 静态报告\n", encoding="utf-8")
        resources = ["/js/app.js", "/css/style.css"]
        resource_bytes = {
            url: (self.rootfs / "webroot_ro" / url.lstrip("/")).read_bytes()
            for url in resources
        }
        hit = {"count": 0}

        class FakeSession:
            def __init__(self, runtime, port=80, host="127.0.0.1",
                         bootstrap_path=None, capture_log=None, log=None, **kwargs):
                self.host = host
                self.port = port
                self.bootstrap_path = bootstrap_path
                self.capture_log = Path(capture_log) if capture_log else None
                self.cookie = "password=x"
                self.error = ""

            def start(self):
                if self.capture_log:
                    self.capture_log.write_text("service boot\n", encoding="utf-8")
                return True

            def stop(self):
                if self.capture_log:
                    with self.capture_log.open("a", encoding="utf-8") as stream:
                        stream.write("service stop\n")

        def fake_http(session, path, timeout, max_bytes=8 * 1024 * 1024):
            if path == "/":
                with (self.rootfs / "var" / "log" / "messages").open(
                        "a", encoding="utf-8") as stream:
                    stream.write("GET / observed\n")
                return {"http_status": 302, "resp_len": 5, "body": b"login",
                        "truncated": False, "elapsed": 0.01, "error": ""}
            if path == "/main.html":
                return {"http_status": 200, "resp_len": 10, "body": b"<html>m</html>",
                        "truncated": False, "elapsed": 0.01, "error": ""}
            if path in resource_bytes:
                data = resource_bytes[path]
                return {"http_status": 200, "resp_len": len(data), "body": data,
                        "truncated": False, "elapsed": 0.01, "error": ""}
            return {"http_status": 404, "resp_len": 0, "body": b"",
                    "truncated": False, "elapsed": 0.01, "error": ""}

        pack = self.base / "observation.zip"
        with patch.object(dynamic_runner, "find_runtime",
                          return_value={"label": "fake", "exe": "/bin/true",
                                        "prefix": [], "env": {}, "args": []}), \
                patch.object(dynamic_runner, "ServiceSession", FakeSession), \
                patch.object(dynamic_observe, "_http_get", side_effect=fake_http):
            result = dynamic_observe.run_for_folder(
                self.folder, binary=str(self.binary), rootfs=str(self.rootfs),
                arch="armel", host="192.168.0.1", bootstrap_path="/main.html",
                resources=resources, log_files=["var/log/messages"],
                service_log=str(self.folder / "observation-service.log"),
                pack=str(pack), run_id="run-1", log=lambda *_: None)
        self.assertEqual(result["status"], "observed")
        self.assertTrue(result["service_started"])
        self.assertTrue(result["health_ok"])
        self.assertEqual(result["resource_count"], 2)
        self.assertEqual(result["resource_consistent"], 2)
        self.assertTrue(result["log_files"][0]["changed"])
        self.assertIn("GET / observed", result["log_files"][0]["tail"])
        self.assertGreater(result["service_log_size"], 0)
        saved = json.loads((self.folder / "observation.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["status"], "observed")
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["observation"]["status"], "observed")
        self.assertIn("MANGO:OBSERVATION:BEGIN",
                      (self.folder / "report.md").read_text(encoding="utf-8"))
        checked = observation.verify(pack)
        self.assertTrue(checked["ok"])
        self.assertEqual(checked["manifest"]["run_id"], "run-1")
        self.assertTrue(result["pack"]["verified"])


if __name__ == "__main__":
    unittest.main()

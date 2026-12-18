import base64
import contextlib
import json
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mango.observation import login_observe


class TestLoginObserve(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    @contextlib.contextmanager
    def serve_login(self, shared):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/":
                    body = b'<input name="graph_id" value="G42">'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                if self.path != "/login.cgi":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("latin-1")
                form = urllib.parse.parse_qs(raw)
                shared["forms"].append(form)
                name = base64.b64decode(form.get("login_name", [""])[0]).decode()
                password = base64.b64decode(form.get("login_pass", [""])[0]).decode()
                if (shared["mode"] == "success" and name == "admin"
                        and password == shared["expected"]):
                    body = b"index.asp"
                else:
                    body = b"login page"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)
        try:
            yield "127.0.0.1", server.server_address[1]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_login_request_success_failure_and_redaction(self):
        probe = "MANGO-ABC"
        shared = {"mode": "success", "expected": probe, "forms": []}
        auth = {
            "path": "/login.cgi", "landing": "/", "username": "admin",
            "password": "{probe}", "success_marker": "index.asp",
            "response_page": "login.asp",
        }
        with self.serve_login(shared) as (host, port):
            ok = login_observe.login_request(host, port, auth, probe, timeout=2)
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["stage"], "verify")
            self.assertEqual(ok["status"], 200)
            self.assertEqual(ok["bytes"], len(b"index.asp"))
            self.assertTrue(ok["graph_id"])
            form = shared["forms"][-1]
            self.assertEqual(
                base64.b64decode(form["login_name"][0]).decode(), "admin")
            self.assertEqual(
                base64.b64decode(form["login_pass"][0]).decode(), probe)
            self.assertEqual(form["graph_id"], ["G42"])
            self.assertNotIn(probe, json.dumps(ok, ensure_ascii=False))

            shared["mode"] = "failure"
            failed = login_observe.login_request(
                host, port, auth, probe, timeout=2)
            self.assertFalse(failed["ok"])
            self.assertEqual(failed["status"], 200)
            self.assertIn("index.asp", failed["error"])

    def test_find_login_observation_in_data_dir(self):
        obs = login_observe.find_login_observation(
            "dir615c2-login",
            sha256="2bc18062ab4555d2523c66f32237eed302655a6ebb7273051bf992e3065ec519")
        self.assertIsNotNone(obs)
        self.assertEqual(obs["id"], "obs-dir615c2-login")
        self.assertEqual(obs["profile"], "dir615c2-login")
        by_id = login_observe.find_login_observation(
            "dir615c2-login", sha256=obs["sha256"],
            observation_id="obs-dir615c2-login")
        self.assertIsNotNone(by_id)
        self.assertIsNone(login_observe.find_login_observation(
            "dir615c2-login", sha256=obs["sha256"],
            observation_id="obs-not-this-one"))

    def test_classification_requires_channel_and_attributes_to_probe(self):
        pre, post = "MANGOCHK-CH-X-PRE", "MANGOCHK-CH-X-POST"
        probe = "MANGO-X"
        control = ["syslogd started", pre, post]
        no_event = login_observe.classify_log_window(
            control, probe, ["login_pass"],
            collector_markers=["syslogd started"],
            channel_markers=[pre, post], channel_ok=True,
            window_complete=True, source="/var/log/messages")
        self.assertEqual(no_event["kind"], "no_event")
        self.assertEqual(no_event["app_lines"], 0)

        channel_bad = login_observe.classify_log_window(
            ["syslogd started"], probe, ["login_pass"],
            collector_markers=["syslogd started"],
            channel_markers=[pre, post], channel_ok=False,
            window_complete=True, source="/var/log/messages")
        self.assertEqual(channel_bad["kind"], "channel_unverified")

        partial = login_observe.classify_log_window(
            [pre, post], probe, ["login_pass"],
            channel_markers=[pre, post], channel_ok=True,
            window_complete=False, source="/var/log/messages")
        self.assertEqual(partial["kind"], "window_partial")

        plain = login_observe.classify_log_window(
            [f"login_pass={probe}"], probe, ["login_pass"],
            channel_ok=True, window_complete=True, source="/var/log/messages")
        self.assertEqual(plain["kind"], "plaintext")
        self.assertEqual(plain["related_events"], 1)
        self.assertNotIn(probe, plain["events"][0]["excerpt"])

        masked = login_observe.classify_log_window(
            [f"password=*** marker={probe}"], probe, ["password"],
            channel_ok=True, window_complete=True, source="/var/log/messages")
        self.assertEqual(masked["kind"], "masked")

        missing = login_observe.classify_log_window(
            [f"event {probe}"], probe, ["login_pass"],
            channel_ok=True, window_complete=True, source="/var/log/messages")
        self.assertEqual(missing["kind"], "field_missing")

        unattributed = login_observe.classify_log_window(
            ["httpd login failed"], probe, ["login_pass"],
            channel_ok=True, window_complete=True, source="/var/log/messages")
        self.assertEqual(unattributed["kind"], "unattributed")
        self.assertEqual(unattributed["related_events"], 0)

    def test_collect_logs_uses_operation_window(self):
        root = self.base / "rootfs"
        source = "/var/log/messages"
        (root / "var" / "log").mkdir(parents=True)
        probe = "MANGO-WINDOW"
        pre, post = "MANGOCHK-CH-W-PRE", "MANGOCHK-CH-W-POST"
        prefix = f"syslogd started\n{pre}\n".encode()
        tail = f"login_pass={probe}\n{post}\n".encode()
        (root / "var" / "log" / "messages").write_bytes(prefix + tail)
        collect_cfg = {
            "files": [source],
            "selfcheck": {"binary": "usr/bin/logger"},
        }
        obs_def = {
            "log": {
                "source": source, "fields": ["login_pass"],
                "collector_markers": ["syslogd started"],
            }
        }
        result = login_observe.collect_logs(
            root, collect_cfg, obs_def, {source: len(prefix)},
            {"marker": pre, "exit": 0}, {"marker": post, "exit": 0},
            probe=probe)
        self.assertTrue(result["channel_ok"])
        self.assertTrue(result["window_complete"])
        self.assertEqual(result["meta"]["window"]["start"], len(prefix))
        self.assertEqual(result["classification"]["kind"], "plaintext")
        self.assertEqual(result["classification"]["app_lines"], 1)
        evidence = "\n".join(result["evidence_lines"])
        self.assertNotIn(probe, evidence)
        self.assertIn("〈本次观察标记值〉", evidence)

    def test_build_observation_exposes_result_and_truthful_incomplete(self):
        profile = {
            "name": "dir615c2-login",
            "firmware": {"binary": "sbin/httpd", "elf_sha256": "a" * 64,
                         "model": "DIR-615C2"},
        }
        obs_def = {
            "id": "obs-dir615c2-login",
            "title": "管理员登录请求与系统日志",
            "profile": "dir615c2-login",
            "operation": {"kind": "login", "path": "/login.cgi",
                          "success_marker": "index.asp"},
            "log": {"source": "/var/log/messages", "fields": ["login_pass"]},
            "coverage": "本次请求与日志源",
        }
        operation = {
            "requested": True, "stage": "verify", "status": 200, "bytes": 131,
            "ok": False, "error": "响应里没有 index.asp",
            "started": time.time() - 1, "finished": time.time(),
            "path": "/login.cgi", "success_marker": "index.asp",
        }
        log_result = {
            "source": "/var/log/messages",
            "meta": {
                "exists": True, "size": 149, "lines": 2, "read_bytes": 149,
                "read_full": True, "truncated": False,
                "window": {"start": 74, "end": 149, "line": 2,
                           "lines": 1, "complete": True},
                "selfcheck": {"configured": True, "ok": True, "pre": True,
                              "post": True, "pre_line": 1, "post_line": 2,
                              "reason": ""},
            },
            "classification": {
                "kind": "no_event", "text": "本次未观察到",
                "related_events": 0, "events": [], "app_lines": 0,
                "unattributed": 0, "unattributed_events": [],
                "channel_ok": True, "window_complete": True,
            },
            "channel_ok": True, "window_complete": True,
        }
        result = login_observe.build_observation(
            profile, obs_def, operation, log_result)
        self.assertTrue(result["observation_ok"])
        self.assertEqual(result["result"]["kind"], "no_event")
        self.assertTrue(result["log"]["channel"]["ok"])

        interrupted = login_observe.build_observation(
            profile, obs_def, None, log_result)
        self.assertFalse(interrupted["observation_ok"])
        self.assertEqual(interrupted["result"]["kind"], "incomplete")


if __name__ == "__main__":
    unittest.main()

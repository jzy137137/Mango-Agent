import http.server
import threading
import unittest

from mango.dynamic.http_probe_runner import header_request, raw_request, run_pre_requests


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []

    def do_GET(self):
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        # Intentionally keep the HTTP/1.1 connection open (no Connection: close).

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length).decode("utf-8", "replace")
        _Handler.seen.append({"path": self.path, "cookie": self.headers.get("Cookie", ""),
                              "body": data})
        if self.path == "/DHMAPI/":
            body = b"<LoginResult>OK</LoginResult><Cookie>0123456789abcdef01234567</Cookie>"
        else:
            body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TestHttpProbeRunner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_raw_request_stops_at_content_length_on_keepalive(self):
        result = raw_request("127.0.0.1", self.port, "/", "", "GET", timeout=1.5)
        self.assertEqual(result["error"], "")
        self.assertIn("200 OK", result["first"])
        self.assertGreaterEqual(result["bytes"], 5)

    def test_pre_request_extracts_cookie_from_body(self):
        _Handler.seen.clear()
        cookies, evidence = run_pre_requests("127.0.0.1", self.port, [{
            "method": "POST", "path": "/DHMAPI/",
            "headers": {"Content-Type": "text/xml", "API-Action": "Login"},
            "body": "<Login/>",
            "cookie_name": "uid",
            "cookie_from_body": "<Cookie>([^<]+)</Cookie>",
        }], timeout=2.0)
        self.assertEqual(cookies, {"uid": "0123456789abcdef01234567"})
        self.assertEqual(evidence[0]["status"], 200)
        result = header_request(
            "127.0.0.1", self.port, "POST", "/trigger", "x",
            {"Content-Type": "text/plain", "Cookie": "uid=0123456789abcdef01234567"},
            timeout=2.0)
        self.assertEqual(result["status"], 200)
        self.assertEqual(_Handler.seen[-1]["cookie"], "uid=0123456789abcdef01234567")


if __name__ == "__main__":
    unittest.main()

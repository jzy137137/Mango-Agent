import unittest

from mango.dynamic import dynamic_routes


class TestDynamicRoutes(unittest.TestCase):
    def test_signature_and_classify(self):
        negative = dynamic_routes.signature("HTTP/1.1 404 Not Found\r\n\r\nmissing", 58)
        positive = dynamic_routes.signature("HTTP/1.1 200 OK\r\n\r\nhome", 300)
        self.assertEqual(negative, (58, "not found,404"))
        self.assertEqual(dynamic_routes.classify(
            "/x", negative, positive, (500, "")), dynamic_routes.HANDLER)
        self.assertEqual(dynamic_routes.classify(
            "/x", negative, positive, (58, "not found,404")), dynamic_routes.NOT_FOUND)
        self.assertEqual(dynamic_routes.classify(
            "/x", negative, positive, (0, "")), dynamic_routes.UNKNOWN)

    def test_probe_uses_positive_and_negative_controls(self):
        real = {"/goform/known"}
        calls = []

        def fake_run(req, runtime, timeout=8.0):
            calls.append(req)
            path = req["path"]
            if path == "/":
                return {"status": "no-crash", "resp": "HTTP/1.1 200 OK\r\n\r\nhome",
                        "resp_len": 300}
            if path in real:
                return {"status": "no-crash", "resp": "HTTP/1.1 200 OK\r\n\r\n<form>",
                        "resp_len": 500}
            if path.startswith("/goform/"):
                return {"status": "no-crash",
                        "resp": "HTTP/1.1 200 Data follows\r\n\r\n",
                        "resp_len": 27}
            return {"status": "no-crash",
                    "resp": "HTTP/1.1 400 Page not found\r\n\r\n",
                    "resp_len": 40}

        result = dynamic_routes.probe(
            ["/goform/known", "/goform/unknown"], fake_run, {"label": "fake"},
            port=8080, timeout=2.0, host="192.168.0.1", log=lambda *a: None)
        self.assertEqual(result["routes"]["/goform/known"]["verdict"],
                         dynamic_routes.HANDLER)
        self.assertEqual(result["routes"]["/goform/unknown"]["verdict"],
                         dynamic_routes.NOT_FOUND)
        self.assertEqual(len(calls), 5)
        self.assertEqual(calls[2]["path"], "/")
        self.assertTrue(all(call["host"] == "192.168.0.1" for call in calls))
        self.assertTrue(calls[2]["headers"]["Host"].startswith("192.168.0.1"))
        self.assertTrue(any(call["path"].startswith("/goform/") and
                            call["path"] != "/goform/known" and
                            call["path"] != "/goform/unknown" for call in calls))

    def test_paths_from_report(self):
        report = {"endpoints": [
            {"endpoint": "/goform/A"},
            {"uri": "goform/B"},
            {"endpoint": "/goform/A"},
            {"endpoint": "/goform/("},
            {"endpoint": ""},
        ]}
        self.assertEqual(dynamic_routes.paths_from_report(report),
                         ["/goform/A", "/goform/B"])

    def test_positive_control_failure_yields_unknown(self):
        def fake_run(req, runtime, timeout=8.0):
            return {"status": "no-crash", "resp": "", "resp_len": 0}

        result = dynamic_routes.probe(["/goform/known"], fake_run, {},
                                      log=lambda *a: None)
        self.assertEqual(result["routes"]["/goform/known"]["verdict"],
                         dynamic_routes.UNKNOWN)


if __name__ == "__main__":
    unittest.main()

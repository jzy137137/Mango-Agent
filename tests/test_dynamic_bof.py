import unittest

from mango.dynamic import dynamic_bof


class TestDynamicBof(unittest.TestCase):
    def test_cyclic_shape(self):
        self.assertEqual(dynamic_bof.cyclic(0), "")
        pattern = dynamic_bof.cyclic(64)
        self.assertEqual(len(pattern), 64)
        self.assertEqual(pattern[:4], "AABA")

    def test_probe_threshold_binary_search(self):
        def make(pattern):
            return {"value": pattern}

        def send(request):
            return {"status": "crash" if len(request["value"]) >= 100 else "no-crash"}

        result = dynamic_bof.probe_threshold(
            None, make, lo=32, hi=256, send=send, log=lambda *_: None)
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["threshold"], 100)
        self.assertLessEqual(result["threshold"], 104)
        self.assertLess(result["between"][0], 100)
        self.assertEqual(result["between"][1], result["threshold"])

    def test_probe_threshold_no_crash(self):
        def make(pattern):
            return {"value": pattern}

        result = dynamic_bof.probe_threshold(
            None, make, lo=32, hi=64,
            send=lambda request: {"status": "no-crash"},
            log=lambda *_: None)
        self.assertFalse(result["ok"])
        self.assertIn("64 字节仍未崩溃", result["reason"])

    def test_with_pattern_supports_body_query_and_header(self):
        base = {"method": "POST", "path": "/goform/X", "param": "x", "value": "v",
                "headers": {"Host": "h", "Content-Length": "3"}, "body": "x=v",
                "channel": "body"}
        pattern = dynamic_bof.cyclic(80)
        body = dynamic_bof._with_pattern(base, pattern)
        self.assertEqual(body["value"], pattern)
        self.assertEqual(int(body["headers"]["Content-Length"]), len(body["body"]))
        self.assertNotIn("x=v", body["body"])

        query = {"method": "GET", "path": "/x?x=v&y=1", "param": "x", "value": "v",
                 "headers": {"Host": "h"}, "body": "", "channel": "query"}
        changed = dynamic_bof._with_pattern(query, pattern)
        self.assertTrue(changed["path"].startswith("/x?"))
        self.assertIn("y=1", changed["path"])
        self.assertNotIn("x=v", changed["path"])

        header = {"method": "GET", "path": "/x", "param": "User-Agent", "value": "v",
                  "headers": {"Host": "h", "User-Agent": "v", "Content-Length": "0"},
                  "body": "", "channel": "header"}
        changed = dynamic_bof._with_pattern(header, pattern)
        self.assertEqual(changed["headers"]["User-Agent"], pattern)

    def test_selects_only_bof_chains(self):
        report = {
            "function": "formX", "address": "0x1000",
            "flow": {"chains": [
                {"source": {"api": "websGetVar", "kind": "external_input_candidate"},
                 "sink": {"api": "strcpy", "sink_category": "bof",
                          "function_address": "0x1000"}},
                {"source": {"api": "websGetVar", "kind": "external_input_candidate"},
                 "sink": {"api": "system", "sink_category": "ci",
                          "function_address": "0x1000"}},
            ]},
            "dynamic_queue": [
                {"chain_index": 0, "function": "formX", "address": "0x1000"},
                {"chain_index": 1, "function": "formX", "address": "0x1000"},
            ],
            "endpoints": [],
        }
        selected = dynamic_bof._bof_chains(report)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0][1]["sink_category"], "bof")


if __name__ == "__main__":
    unittest.main()

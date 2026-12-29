import unittest

from mango.dynamic import request_fuzzer


class TestRequestFuzzer(unittest.TestCase):
    def setUp(self):
        self.request = {
            "method": "POST", "path": "/set",
            "param": "value", "value": "seed",
            "body": "value=seed",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        }

    def test_mutations_cover_types_boundaries_and_control_characters(self):
        mutations = request_fuzzer.mutations_for_value("seed", max_length=64)
        values = {value for _, value in mutations}
        self.assertIn("", values)
        self.assertIn("A", values)
        self.assertIn("../../", values)
        self.assertIn("null", values)
        self.assertIn("%s" * 16, values)
        self.assertTrue(all(len(value) <= 64 for value in values))
        labels = {label for label, _ in mutations}
        self.assertIn("type:integer", labels)
        self.assertIn("dotdot", labels)

    def test_second_generation_mutates_a_coverage_adding_seed(self):
        calls = []

        def collect(candidate, **kwargs):
            value = candidate["value"]
            calls.append(value)
            if value == "0":
                return {"ok": True, "pcs": {1, 2}, "exit": 0, "bytes": 1}
            if value == "00":
                return {"ok": True, "pcs": {1, 2, 3}, "exit": 0, "bytes": 2}
            return {"ok": True, "pcs": {1}, "exit": 0, "bytes": len(value)}

        result = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=60, max_generations=2, max_corpus=8,
            max_length=64, collect=collect, log=lambda *a, **k: None)
        self.assertEqual(result["base"]["status"], "ok")
        self.assertFalse(result["positive"])
        self.assertGreaterEqual(result["new_coverage"], 2)
        corpus = result["corpus"]
        first = next(item for item in corpus if item["value_preview"] == "0")
        second = next(item for item in corpus
                      if item["value_preview"] == "00")
        self.assertEqual(first["parent_id"], 0)
        self.assertEqual(second["parent_id"], first["id"])
        self.assertEqual(second["generation"], 2)
        self.assertEqual(calls[0], "seed")
        self.assertGreaterEqual(len(result["attempts"]), 3)

    def test_crash_stops_the_corpus_loop(self):
        calls = []

        def collect(candidate, **kwargs):
            calls.append(candidate["value"])
            if candidate["value"] == "0":
                return {"ok": False, "pcs": {1}, "exit": -11, "bytes": 1}
            return {"ok": True, "pcs": {1}, "exit": 0, "bytes": 4}

        result = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=30, max_generations=3, collect=collect,
            log=lambda *a, **k: None)
        self.assertTrue(result["positive"])
        self.assertEqual(len(result["attempts"]), 1)
        self.assertEqual(result["attempts"][0]["status"], "crash")
        self.assertEqual(len(result["positive_attempts"]), 1)
        self.assertEqual(calls, ["seed", "0"])

    def test_initial_seen_skips_base_collection(self):
        calls = []

        def collect(candidate, **kwargs):
            calls.append(candidate["value"])
            return {"ok": True, "pcs": {2}, "exit": 0, "bytes": 1}

        result = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=1, max_generations=1, initial_seen={1},
            collect=collect, log=lambda *a, **k: None)
        self.assertEqual(result["base"]["status"], "seeded")
        self.assertEqual(len(calls), 1)
        self.assertNotEqual(calls[0], "seed")
        self.assertEqual(result["attempts"][0]["new_pcs"], 1)

    def test_missing_param_and_base_failure_are_explicit(self):
        result = request_fuzzer.fuzz_request(
            {"value": "seed"}, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            collect=lambda *a, **k: {"ok": True, "pcs": set()},
            log=lambda *a, **k: None)
        self.assertIn("param", result["error"])
        result = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            collect=lambda *a, **k: {"ok": False, "pcs": set(),
                                     "error": "not ready"},
            log=lambda *a, **k: None)
        self.assertIn("not ready", result["error"])
        self.assertEqual(result["attempts"], [])


if __name__ == "__main__":
    unittest.main()

import unittest
import urllib.parse

from mango.dynamic import request_fuzzer


class TestRequestFuzzer(unittest.TestCase):
    def setUp(self):
        self.request = {
            "method": "POST", "path": "/set",
            "param": "value", "value": "seed",
            "body": "value=seed",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        }

    def _guard_report(self):
        return {"flow": {"chains": [{
            "source": {"api": "websGetVar",
                       "arguments": ['"funcname"']},
            "guard": ('v = sub_2BA8C(req, "funcname"); '
                      'if (strcmp(v, "save_list_data")) { }'),
        }]}}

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

    def test_guard_field_variant_can_hit_positive(self):
        report = self._guard_report()

        def collect(candidate, **kwargs):
            body = dict(urllib.parse.parse_qsl(
                candidate["body"], keep_blank_values=True))
            if body.get("funcname") == "save_list_data":
                return {"ok": False, "pcs": {1, 2}, "exit": -11,
                        "bytes": len(candidate["body"])}
            return {"ok": True, "pcs": {1}, "exit": 0,
                    "bytes": len(candidate["body"])}

        result = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=20, max_generations=2, report=report,
            guard_field_limit=4, collect=collect, log=lambda *a, **k: None)
        self.assertTrue(result["positive"])
        self.assertEqual(len(result["attempts"]), 1)
        attempt = result["attempts"][0]
        self.assertEqual(attempt["operator"], "guard_field")
        self.assertEqual(attempt["generation"], 1)
        self.assertEqual(attempt["fields"]["funcname"], "save_list_data")
        self.assertEqual(result["positive_attempts"][0]["fields"]["funcname"],
                         "save_list_data")

    def test_guard_parent_source_mutation_keeps_fields_in_next_generation(self):
        report = self._guard_report()

        def collect(candidate, **kwargs):
            body = dict(urllib.parse.parse_qsl(
                candidate["body"], keep_blank_values=True))
            guarded = body.get("funcname") == "save_list_data"
            value = body.get("value", "")
            if guarded and value == "seed":
                pcs = {1, 2}
            elif guarded and value == "0":
                pcs = {1, 2, 3}
            else:
                pcs = {1}
            return {"ok": True, "pcs": pcs, "exit": 0,
                    "bytes": len(candidate["body"])}

        result = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=60, max_generations=2, max_corpus=8,
            report=report, guard_field_limit=4, collect=collect,
            log=lambda *a, **k: None)
        self.assertFalse(result["positive"])
        guard_attempts = [item for item in result["attempts"]
                          if item["operator"] == "guard_field"]
        self.assertEqual(len(guard_attempts), 1)
        second = [item for item in result["corpus"]
                  if item["generation"] == 2 and item["value_preview"] == "0"]
        self.assertEqual(len(second), 1)
        self.assertEqual(second[0]["fields"]["funcname"], "save_list_data")
        second_attempts = [item for item in result["attempts"]
                           if item["generation"] == 2 and item.get("fields")]
        self.assertTrue(second_attempts)
        self.assertEqual(second_attempts[0]["fields"]["funcname"],
                         "save_list_data")

    def test_edge_only_new_coverage_becomes_corpus_parent(self):
        def collect(candidate, **kwargs):
            value = candidate["value"]
            if value == "seed":
                return {"ok": True, "pcs": {1}, "edges": {(1, 2)},
                        "exit": 0, "bytes": 1}
            if value == "0":
                return {"ok": True, "pcs": {1},
                        "edges": {(1, 2), (2, 3)},
                        "exit": 0, "bytes": 2}
            return {"ok": True, "pcs": {1}, "edges": {(1, 2)},
                    "exit": 0, "bytes": len(value)}

        result = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=12, max_generations=2, max_corpus=8,
            collect=collect, log=lambda *a, **k: None)
        self.assertFalse(result["positive"])
        self.assertEqual(result["base"]["edges"], 1)
        self.assertEqual(result["edge_coverage_total"], 2)
        self.assertEqual(result["new_edge_coverage"], 2)
        first = result["attempts"][0]
        self.assertEqual(first["new_pcs"], 0)
        self.assertEqual(first["new_edges"], 1)
        parent = next(item for item in result["corpus"]
                      if item["value_preview"] == "0")
        self.assertEqual(parent["parent_id"], 0)
        self.assertEqual(parent["edges"], 2)

    def test_guard_field_fails_closed_without_report_or_supported_channel(self):
        def collect(candidate, **kwargs):
            return {"ok": True, "pcs": {1}, "exit": 0, "bytes": 4}

        missing = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=1, max_generations=1, report=None,
            guard_field_limit=4, collect=collect, log=lambda *a, **k: None)
        self.assertIn("report is missing", missing["guard_field_error"])
        self.assertTrue(all(item["operator"] != "guard_field"
                            for item in missing["attempts"]))

        disabled = request_fuzzer.fuzz_request(
            self.request, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=1, max_generations=1, report=self._guard_report(),
            guard_field_limit=0, collect=collect, log=lambda *a, **k: None)
        self.assertEqual(disabled["guard_field_error"], "")
        self.assertTrue(all(item["operator"] != "guard_field"
                            for item in disabled["attempts"]))

        header = dict(self.request, channel="header", body="")
        unsupported = request_fuzzer.fuzz_request(
            header, arch="mips", rootfs="/tmp/rootfs",
            binary="/tmp/rootfs/bin/httpd", host="127.0.0.1", port=80,
            max_candidates=1, max_generations=1, report=self._guard_report(),
            guard_field_limit=4, collect=collect, log=lambda *a, **k: None)
        self.assertIn("form or query", unsupported["guard_field_error"])
        self.assertTrue(all(item.get("operator") != "guard_field"
                            for item in unsupported["attempts"]))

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

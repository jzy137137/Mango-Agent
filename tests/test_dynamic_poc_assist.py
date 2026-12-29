import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import dynamic_poc_assist
from mango.dynamic import dynamic_runner


def write(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


class TestDynamicPocAssist(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        write(self.folder / "report.json", {
            "schema": "firmware-study/1", "function": "form_test",
            "binary": "/tmp/httpd",
            "flow": {"chains": [{
                "source": {"api": "sub_100", "source_param": "ssid"},
                "sink": {"api": "strcpy", "sink_category": "bof",
                         "arguments": ["%s", "v1"], "guard": "if (check(a1)) strcpy(v1, a1);"},
                "guard": "if (check(a1)) strcpy(v1, a1);",
            }]},
        })
        base_headers = {
            "Host": "127.0.0.1:80",
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": "8", "Connection": "close",
        }
        self.dynamic = {
            "schema": "mango-dynamic-validation/1",
            "measurements": {
                "binary": "/tmp/httpd", "rootfs": "/tmp/rootfs", "arch": "mipsel",
                "host": "127.0.0.1", "port": 80, "timeout": 3.0,
                "bootstrap_path": "/main.html", "cmd": "touch /tmp/effect",
                "check": "/tmp/effect", "max_payloads": 3,
            },
            "results": [{
                "chain_index": 0, "function": "form_test",
                "verdict": "dynamic_no_crash", "endpoint": "/goform/test",
                "source_param": "ssid", "sink": "strcpy", "sink_category": "bof",
                "rows": [{
                    "req": {"channel": "form", "param": "ssid", "value": "A" * 8,
                            "method": "POST", "path": "/goform/test", "host": "127.0.0.1",
                            "port": 80, "headers": base_headers, "body": "ssid=AAAAAAAA"},
                    "result": {"status": "no-crash", "resp": "HTTP/1.1 200 OK\n\nok",
                               "resp_len": 22},
                }],
            }],
        }
        write(self.folder / "dynamic.json", self.dynamic)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_validates_model_suggestions(self):
        raw = json.dumps({"candidates": [
            {"param": "ssid", "value": "B" * 32, "reason": "长值",
             "fields": {"submit-url": "/x.asp"}},
            {"param": "not_allowed", "value": "x"},
            {"param": "ssid", "value": "C" * 5000},
            {"param": "ssid", "value": "B" * 32,
             "fields": {"submit-url": "/x.asp"}},
        ]})
        accepted, rejected = dynamic_poc_assist.parse_suggestions(
            raw, ["ssid"], max_candidates=3, max_value_len=100)
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0]["value"], "B" * 32)
        self.assertEqual(accepted[0]["fields"], {"submit-url": "/x.asp"})
        self.assertEqual(len(rejected), 3)
        self.assertIn("allowed_params", rejected[0]["error"])
        self.assertIn("max_value_len", rejected[1]["error"])
        self.assertIn("重复", rejected[2]["error"])

    def test_suggest_writes_candidates_without_changing_dynamic_verdict(self):
        calls = []
        original = (self.folder / "dynamic.json").read_text(encoding="utf-8")

        def chat(messages, **options):
            calls.append((messages, options))
            return json.dumps({"candidates": [
                {"param": "ssid", "value": "B" * 32, "reason": "review target"}]})

        document = dynamic_poc_assist.suggest_for_folder(
            self.folder, chat, max_chains=1, max_candidates=2, model_name="fake-model")
        self.assertEqual(document["counts"]["candidates_valid"], 1)
        self.assertEqual(document["counts"]["candidates_verified"], 0)
        self.assertEqual(document["chains"][0]["candidates"][0]["value"], "B" * 32)
        packet = json.loads(calls[0][0][1]["content"].split("\n", 1)[1])
        self.assertIn("guard_excerpt", packet)
        self.assertIn("propagation_evidence", packet)
        self.assertIn("input_dependency", packet)
        self.assertIn("path_priority", packet)
        self.assertEqual(calls[0][1]["max_tokens"], 4096)
        self.assertTrue((self.folder / "poc-assist.json").is_file())
        self.assertTrue((self.folder / "poc-assist.md").is_file())
        self.assertEqual((self.folder / "dynamic.json").read_text(encoding="utf-8"), original)
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["poc_assist"]["counts"]["candidates_valid"], 1)
        html_text = (self.folder / "dynamic-report.html").read_text(encoding="utf-8")
        self.assertIn("LLM PoC 候选", html_text)
        self.assertIn("poc-assist.md", html_text)

    def test_include_taint_runs_taint_assist_after_candidates(self):
        responses = [
            json.dumps({"candidates": [
                {"param": "ssid", "value": "B" * 32, "reason": "candidate"}]}),
            json.dumps({"taint": "tainted", "confidence": 0.7,
                        "reason": "propagation reaches strcpy", "candidates": []}),
        ]

        def chat(messages, **options):
            return responses.pop(0)

        document = dynamic_poc_assist.suggest_for_folder(
            self.folder, chat, max_chains=1, max_candidates=2,
            include_taint=True)
        analysis = document["chains"][0]["taint_analysis"]
        self.assertEqual(analysis["taint"], "tainted")
        self.assertEqual(analysis["chain_index"], 0)
        self.assertTrue(document["scope"]["include_taint"])
        self.assertIn("LLM taint",
                      (self.folder / "poc-assist.md").read_text(encoding="utf-8"))

    def test_build_candidate_request_replaces_body_and_keeps_other_fields(self):
        base = self.dynamic["results"][0]["rows"][0]["req"]
        request = dynamic_poc_assist.build_candidate_request(
            base, {"param": "ssid", "value": "B" * 8,
                   "fields": {"submit-url": "/index.asp"}})
        self.assertIn("submit-url=%2Findex.asp", request["body"])
        self.assertIn("ssid=BBBBBBBB", request["body"])
        self.assertEqual(request["headers"]["Content-Length"], str(len(request["body"])))
        query = dict(base, channel="query", path="/goform/test?ssid=old&x=1",
                     headers={"Host": "127.0.0.1:80"})
        request = dynamic_poc_assist.build_candidate_request(
            query, {"param": "ssid", "value": "a b"})
        self.assertIn("ssid=a+b", request["path"])
        self.assertIn("x=1", request["path"])
        self.assertNotIn("ssid=old", request["path"])
        header = dict(base, channel="header", param="Cookie",
                      headers={"Cookie": "old"})
        request = dynamic_poc_assist.build_candidate_request(
            header, {"param": "Cookie", "value": "new=1"})
        self.assertEqual(request["headers"]["Cookie"], "new=1")
        self.assertEqual(request["body"], "")

    def test_verify_runs_saved_candidates_and_leaves_verdict_alone(self):
        def chat(messages, **options):
            return json.dumps({"candidates": [
                {"param": "ssid", "value": "B" * 32, "reason": "crash probe"}]})

        dynamic_poc_assist.suggest_for_folder(self.folder, chat, max_candidates=1)
        original_dynamic = (self.folder / "dynamic.json").read_text(encoding="utf-8")
        fake_runtime = {"label": "fake-runtime", "prefix": ["x"], "exe": "/tmp/httpd"}
        fake_result = {"status": "crash", "signal": "SIGSEGV", "exit": -11,
                       "resp_len": 0, "elapsed": 0.1, "runtime": "fake-runtime"}
        with mock.patch.object(dynamic_runner, "find_runtime", return_value=fake_runtime), \
                mock.patch.object(dynamic_runner, "run_isolated_request",
                                  return_value=fake_result) as run_request:
            document = dynamic_poc_assist.verify_for_folder(self.folder)
        self.assertEqual(run_request.call_count, 1)
        candidate = document["chains"][0]["candidates"][0]
        self.assertEqual(candidate["verification"]["status"], "crash")
        self.assertEqual(candidate["verification"]["oracle_verdict"],
                         "crash_unverified")
        self.assertFalse(candidate["verification"]["valid_for_no_crash"])
        self.assertEqual(document["counts"]["candidates_verified"], 1)
        self.assertEqual(document["counts"]["candidates_positive"], 1)
        self.assertEqual((self.folder / "dynamic.json").read_text(encoding="utf-8"),
                         original_dynamic)
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["poc_assist"]["chains"][0]["positive_count"], 1)

    def test_attempts_expose_schema_hint_for_invalid_string_member(self):
        result = {"rows": [{
            "req": {"param": "x", "value": "abc"},
            "result": {"status": "no-crash",
                       "resp": "_ErrorInvalidInput: Invalid string member value"}}]}
        attempts = dynamic_poc_assist._attempts(result)
        self.assertEqual(attempts[0]["schema_hint"]["kind"], "type_mismatch")
        self.assertIn("integer", attempts[0]["schema_hint"]["suggested_types"])

    def test_build_messages_includes_compact_firmagent_corpus_context(self):
        coverage = {
            "chains": [{
                "chain_index": 0, "input_dependency":
                    {"input_dependent": True, "new_pcs": 3},
                "firmagent": {
                    "positive": False, "new_coverage": 3,
                    "coverage_total": 8, "max_generations": 2,
                    "max_corpus": 3, "corpus": [{}, {}],
                    "attempts": [
                        {"generation": 1, "operator": "type:integer",
                         "new_pcs": 2, "pcs": 4, "status": "no-crash"},
                        {"generation": 2, "operator": "length:A",
                         "new_pcs": 1, "pcs": 5, "status": "no-crash"},
                    ],
                },
            }],
        }
        write(self.folder / "coverage-feedback.json", coverage)
        report = json.loads((self.folder / "report.json").read_text(
            encoding="utf-8"))
        _messages, packet = dynamic_poc_assist.build_messages(
            self.folder, self.dynamic["results"][0], report, max_candidates=2)
        firmagent = packet["firmagent"]
        self.assertEqual(firmagent["attempt_count"], 2)
        self.assertEqual(firmagent["corpus_size"], 2)
        self.assertEqual(firmagent["new_coverage"], 3)
        self.assertIn("type:integer", firmagent["operators"])
        self.assertEqual(len(firmagent["evidence"]), 2)
        self.assertTrue(packet["input_dependency"]["input_dependent"])


if __name__ == "__main__":
    unittest.main()

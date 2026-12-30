"""Tests for the bounded coverage-feedback length-extension pilot."""
import json
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from mango.dynamic import dynamic_coverage_feedback as cf
from mango.dynamic import mutation_knowledge as mk
from mango.dynamic.repair_knowledge import RepairKnowledge


class TestCoverageFeedback(unittest.TestCase):
    def test_with_value_replaces_source_field_and_preserves_others(self):
        req = {"param": "x", "value": "old", "body": "x=old&other=keep",
               "headers": {"Content-Length": "15",
                           "Content-Type": "application/x-www-form-urlencoded"}}
        out = cf.with_value(req, "new")
        self.assertEqual(out["value"], "new")
        self.assertEqual(dict(urllib.parse.parse_qsl(out["body"])),
                         {"x": "new", "other": "keep"})
        self.assertEqual(out["headers"]["Content-Length"], str(len(out["body"])))
        self.assertEqual(req["value"], "old")

    def test_input_dependency_signal_counts_edge_delta(self):
        signal = cf.input_dependency_signal({
            "positive": False,
            "steps": [
                {"status": "ok", "new_pcs": 5, "new_edges": 5},
                {"status": "ok", "new_pcs": 0, "new_edges": 2},
            ],
        })
        self.assertTrue(signal["input_dependent"])
        self.assertEqual(signal["new_pcs_observed"], 0)
        self.assertEqual(signal["new_edges_observed"], 2)
        self.assertEqual(signal["max_new_edges"], 2)

    def test_firmagent_corpus_hook_is_opt_in_and_merges_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            req = {"param": "x", "value": "seed",
                   "body": "x=seed", "method": "POST",
                   "headers": {"Content-Type":
                               "application/x-www-form-urlencoded"}}
            dynamic = {
                "measurements": {"rootfs": tmp, "binary": "httpd",
                                 "arch": "armel", "host": "127.0.0.1",
                                 "port": 80},
                "results": [{"function": "formTest", "chain_index": 0,
                             "verdict": "dynamic_no_crash",
                             "sink_category": "bof", "source_param": "x",
                             "rows": [{"req": req}]}],
            }
            (folder / "dynamic.json").write_text(
                json.dumps(dynamic), encoding="utf-8")
            base = {"ok": True, "pcs": {1}, "edges": {(1, 2)}, "exit": 0}
            fake_fuzz = mock.Mock(return_value={
                "positive": True,
                "attempts": [{"status": "crash", "new_pcs": 1}],
                "corpus": [], "new_coverage": 1,
            })
            with mock.patch.object(cf.dynamic_coverage,
                                   "collect_for_request",
                                   return_value=base), \
                    mock.patch.object(cf.request_fuzzer,
                                      "fuzz_request", fake_fuzz):
                doc = cf.run_for_folder(
                    folder, max_rounds=0, write=False,
                    firmagent_candidates=2, firmagent_generations=1,
                    log=lambda *a: None)
                self.assertTrue(doc["chains"][0]["positive"])
                self.assertIn("firmagent", doc["chains"][0])
            fake_fuzz.assert_called_once()
            kwargs = fake_fuzz.call_args.kwargs
            self.assertEqual(kwargs["max_candidates"], 2)
            self.assertEqual(kwargs["initial_seen"], {1})
            self.assertEqual(kwargs["initial_edges"], {(1, 2)})
            self.assertIn("seed", kwargs["tried_values"])
            self.assertEqual(kwargs["guard_field_limit"], 8)
            self.assertIn("report", kwargs)

            fake_off = mock.Mock()
            with mock.patch.object(cf.dynamic_coverage,
                                   "collect_for_request",
                                   return_value=base), \
                    mock.patch.object(cf.request_fuzzer,
                                      "fuzz_request", fake_off):
                doc_off = cf.run_for_folder(
                    folder, max_rounds=0, write=False,
                    log=lambda *a: None)
            fake_off.assert_not_called()
            self.assertNotIn("firmagent", doc_off["chains"][0])

    def test_positive_length_extension_is_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            req = {"param": "x", "value": "A" * 200,
                   "body": "x=" + "A" * 200, "channel": "form", "method": "POST",
                   "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
            dynamic = {
                "measurements": {"rootfs": tmp, "binary": "httpd", "arch": "armel",
                                 "host": "127.0.0.1", "port": 80},
                "results": [{"function": "formTest", "chain_index": 0,
                             "verdict": "dynamic_no_crash", "sink_category": "bof",
                             "source_param": "x", "rows": [{"req": req}]}],
            }
            (folder / "dynamic.json").write_text(json.dumps(dynamic), encoding="utf-8")
            results = iter([
                {"ok": True, "pcs": {1, 2}, "exit": None},
                {"ok": True, "pcs": {1, 2, 3}, "exit": None},
                {"ok": True, "pcs": {1, 2, 3, 4}, "exit": -11},
            ])
            calls = []

            def fake_collect(request, **kwargs):
                calls.append(len(request["value"]))
                return next(results)

            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   side_effect=fake_collect):
                doc = cf.run_for_folder(folder, max_length=800, max_rounds=4,
                                        dfilter="0x8000..0xefce0",
                                        log=lambda *a: None)
            chain = doc["chains"][0]
            self.assertTrue(chain["positive"])
            self.assertEqual([s["length"] for s in chain["steps"]], [200, 400, 800])
            self.assertEqual(calls, [200, 400, 800])
            self.assertEqual(doc["positive_chains"], [{"chain_index": 0,
                                                       "function": "formTest"}])
            self.assertTrue(chain["input_dependency"]["input_dependent"])
            self.assertEqual(doc["input_dependent_chains"], [0])
            self.assertIn("failure_signature", chain)
            self.assertIn("strategy_order", chain)
            self.assertTrue((folder / "coverage-feedback.json").is_file())

    def test_pre_requests_are_forwarded_to_coverage_collector(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            req = {"param": "x", "value": "A" * 64,
                   "body": "x=" + "A" * 64, "channel": "form",
                   "method": "POST",
                   "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
            sequence = {"steps": [{"method": "POST", "path": "/login/Auth",
                                   "body": "username=admin&password=x"}]}
            dynamic = {
                "measurements": {"rootfs": tmp, "binary": "httpd",
                                 "arch": "armel", "host": "127.0.0.1",
                                 "port": 80, "pre_requests": sequence},
                "results": [{"function": "formTest", "chain_index": 0,
                             "verdict": "dynamic_no_crash",
                             "sink_category": "bof", "source_param": "x",
                             "rows": [{"req": req}]}],
            }
            (folder / "dynamic.json").write_text(json.dumps(dynamic),
                                                 encoding="utf-8")
            seen = []

            def fake_collect(request, **kwargs):
                seen.append(kwargs.get("pre_requests"))
                return {"ok": True, "pcs": {1}, "exit": None}

            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   side_effect=fake_collect):
                cf.run_for_folder(folder, max_rounds=0, max_length=64,
                                  dfilter=None, log=lambda *a: None)
            self.assertTrue(seen)
            self.assertTrue(all(item == sequence for item in seen))

    def test_no_new_coverage_stops_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            req = {"param": "x", "value": "A" * 64, "body": "x=" + "A" * 64}
            dynamic = {"measurements": {"rootfs": tmp, "binary": "httpd"},
                       "results": [{"function": "formTest", "chain_index": 0,
                                    "verdict": "dynamic_no_crash", "sink_category": "bof",
                                    "source_param": "x", "rows": [{"req": req}]}]}
            (folder / "dynamic.json").write_text(json.dumps(dynamic), encoding="utf-8")
            fake = iter([{"ok": True, "pcs": {1}, "exit": None},
                         {"ok": True, "pcs": {1}, "exit": None}])
            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   side_effect=lambda request, **kw: next(fake)):
                doc = cf.run_for_folder(folder, max_length=4096, max_rounds=4,
                                        log=lambda *a: None)
            self.assertFalse(doc["chains"][0]["positive"])
            self.assertEqual(len(doc["chains"][0]["steps"]), 2)
            self.assertFalse(doc["chains"][0]["input_dependency"]["input_dependent"])

    def test_schema_type_mutations_after_invalid_string(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            req = {"param": "x", "value": "abc", "body": "x=abc"}
            dynamic = {
                "measurements": {"rootfs": tmp, "binary": "httpd"},
                "results": [{
                    "function": "formTest", "chain_index": 0,
                    "verdict": "dynamic_no_crash", "sink_category": "bof",
                    "source_param": "x",
                    "rows": [{"req": req,
                              "result": {"status": "no-crash",
                                         "resp": "_ErrorInvalidInput: "
                                                 "Invalid string member value"}}]}],
            }
            (folder / "dynamic.json").write_text(
                json.dumps(dynamic), encoding="utf-8")
            calls = []

            def fake_collect(request, **kwargs):
                calls.append(request["value"])
                if request["value"] == "0":
                    return {"ok": True, "pcs": {1, 2}, "exit": -11}
                return {"ok": True, "pcs": {1}, "exit": None}

            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   side_effect=fake_collect):
                doc = cf.run_for_folder(folder, max_length=4096,
                                        max_rounds=4, log=lambda *a: None)
            chain = doc["chains"][0]
            self.assertTrue(chain["positive"])
            self.assertEqual(chain["schema_hint"]["kind"], "type_mismatch")
            self.assertTrue(any(m.get("type") == "integer" and
                                m.get("status") == "crash"
                                for m in chain["schema_mutations"]))
            self.assertEqual(calls[0], "abc")
            self.assertIn("0", calls)

    def test_guard_required_field_mutation_adds_funcname(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            req = {"param": "x", "value": "abc", "body": "x=abc"}
            dynamic = {
                "measurements": {"rootfs": tmp, "binary": "httpd"},
                "results": [{
                    "function": "formSetCfm", "chain_index": 0,
                    "verdict": "dynamic_no_crash", "sink_category": "bof",
                    "source_param": "x", "rows": [{"req": req}]}],
            }
            (folder / "dynamic.json").write_text(
                json.dumps(dynamic), encoding="utf-8")
            report = {"flow": {"chains": [{
                "guard": 'char *v = sub_2BA8C(a1, "funcname"); '
                         'if (!strcmp(v, "save_list_data")) { }'}]}}
            (folder / "report.json").write_text(
                json.dumps(report), encoding="utf-8")
            calls = []

            def fake_collect(request, **kwargs):
                calls.append(request.get("body", ""))
                if "funcname=save_list_data" in request.get("body", ""):
                    return {"ok": True, "pcs": {1, 2}, "exit": -11}
                return {"ok": True, "pcs": {1}, "exit": None}

            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   side_effect=fake_collect):
                doc = cf.run_for_folder(folder, max_length=4096,
                                        max_rounds=4, log=lambda *a: None)
            chain = doc["chains"][0]
            self.assertTrue(chain["positive"])
            self.assertTrue(any("funcname=save_list_data" in c for c in calls))
            self.assertTrue(any(m.get("fields", {}).get("funcname") == "save_list_data"
                                for m in chain.get("field_mutations", [])))

    def test_sink_category_filter_can_include_fmt(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            req = {"param": "x", "value": "abc", "body": "x=abc"}
            dynamic = {
                "measurements": {"rootfs": tmp, "binary": "httpd"},
                "results": [{"function": "fmtFn", "chain_index": 2,
                             "verdict": "dynamic_no_crash", "sink_category": "fmt",
                             "source_param": "x", "rows": [{"req": req}]}],
            }
            (folder / "dynamic.json").write_text(json.dumps(dynamic),
                                                 encoding="utf-8")
            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   return_value={"ok": True, "pcs": {1},
                                                 "exit": None}):
                default = cf.run_for_folder(folder, max_rounds=0, write=False,
                                            log=lambda *a: None)
                fmt = cf.run_for_folder(folder, max_rounds=0, write=False,
                                        sink_categories=("fmt",), log=lambda *a: None)
            self.assertEqual(default["chains"], [])
            self.assertEqual(len(fmt["chains"]), 1)

    def test_prioritize_orders_near_sink_chain_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            report = {"flow": {"chains": [
                {"source": {"index": 0}, "sink": {"index": 10}},
                {"source": {"index": 0}, "sink": {"index": 2}},
            ]}}
            (folder / "report.json").write_text(json.dumps(report),
                                                 encoding="utf-8")
            req = {"param": "x", "value": "abc", "body": "x=abc"}
            dynamic = {
                "measurements": {"rootfs": tmp, "binary": "httpd"},
                "results": [
                    {"function": "f", "chain_index": 0,
                     "verdict": "dynamic_no_crash", "sink_category": "bof",
                     "rows": [{"req": req}]},
                    {"function": "f", "chain_index": 1,
                     "verdict": "dynamic_no_crash", "sink_category": "bof",
                     "rows": [{"req": req}]},
                ],
            }
            (folder / "dynamic.json").write_text(json.dumps(dynamic),
                                                 encoding="utf-8")
            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   return_value={"ok": True, "pcs": {1},
                                                 "exit": None}):
                doc = cf.run_for_folder(folder, max_rounds=0, write=False,
                                        prioritize=True, log=lambda *a: None)
            self.assertEqual([c["chain_index"] for c in doc["chains"]], [1, 0])
            self.assertIn("priority", doc["chains"][0])

    def test_knowledge_order_runs_schema_before_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            report = {"flow": {"chains": [
                {"source": {"index": 0}, "sink": {"index": 1}}]}}
            (folder / "report.json").write_text(json.dumps(report),
                                                 encoding="utf-8")
            req = {"param": "x", "value": "abc", "body": "x=abc"}
            result = {"function": "f", "chain_index": 0,
                      "verdict": "dynamic_no_crash", "sink_category": "bof",
                      "sink": "strcpy", "source_api": "websGetVar",
                      "rows": [{"req": req, "result": {"resp": "integer only"}}]}
            dynamic = {"measurements": {"rootfs": tmp, "binary": "httpd"},
                       "results": [result]}
            (folder / "dynamic.json").write_text(json.dumps(dynamic),
                                                 encoding="utf-8")
            knowledge = RepairKnowledge(folder / "knowledge.json")
            signature = mk.mutation_signature(result)
            knowledge.record_attempt(signature + "::schema", "schema")
            knowledge.record_success(signature + "::schema", "schema")
            calls = []

            def fake_collect(candidate, **kwargs):
                calls.append(candidate)
                if len(calls) == 1:
                    return {"ok": True, "pcs": {1}, "exit": None}
                return {"ok": True, "pcs": {1, 2}, "exit": -11}

            with mock.patch.object(cf.dynamic_coverage, "collect_for_request",
                                   side_effect=fake_collect), \
                    mock.patch.object(cf, "schema_hints",
                                      return_value={"suggested_types": ["integer"]}), \
                    mock.patch("mango.dynamic.guard_fields.field_candidates",
                               return_value=[{"other": "X"}]):
                doc = cf.run_for_folder(folder, max_rounds=0, write=False,
                                        knowledge=knowledge,
                                        log=lambda *a: None)
            chain = doc["chains"][0]
            self.assertEqual(chain["strategy_order"][0], "schema")
            self.assertTrue(chain["positive"])
            self.assertIn("schema_mutations", chain)
            self.assertNotIn("field_mutations", chain)
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()

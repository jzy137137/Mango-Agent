import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mango.dynamic import auto_batch


class TestAutoBatch(unittest.TestCase):
    def test_batch_records_skips_and_truth_recall(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            root.mkdir()
            for name, function, queue in (
                    ("C0179-a0", "formSetCfm", [{"chain_index": 3}]),
                    ("C0003-a0", "formQuickIndex", [])):
                d = root / name
                d.mkdir()
                (d / "report.json").write_text(json.dumps({
                    "function": function, "dynamic_queue": queue}))
            truth = Path(tmp) / "truth.json"
            truth.write_text(json.dumps({"functions": {
                "formsetcfm": ["CVE-1"], "formquickindex": ["CVE-2"],
                "missing": ["CVE-3"]}}))
            with mock.patch.object(auto_batch.auto_loop, "run_for_folder",
                                   return_value={"status": "positive",
                                                 "dynamic_verdicts": {"dynamic_crash": 1},
                                                 "positive_chains": [{"chain_index": 3}],
                                                 "dynamic_ran": True,
                                                 "environment": {"profile": "ac15-httpd"}}):
                summary = auto_batch.run_batch(
                    root, rootfs=tmp, truth_path=truth,
                    log=lambda *a: None)
            self.assertEqual(len(summary["records"]), 2)
            by = {r["function"]: r for r in summary["records"]}
            self.assertEqual(by["formSetCfm"]["status"], "positive")
            self.assertEqual(by["formQuickIndex"]["status"], "skipped_no_queue")
            self.assertEqual(summary["truth"]["truth_tested"], 1)
            self.assertEqual(summary["truth"]["truth_positive_functions"],
                             ["formsetcfm"])
            self.assertEqual(summary["truth"]["recall_on_tested_truth"], 1.0)
            self.assertIn("missing", summary["truth"]["truth_untested"])
            self.assertTrue((root / "auto-batch-summary.json").is_file())

    def test_resume_reuses_auto_loop_without_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            folder = root / "C0001"
            folder.mkdir(parents=True)
            (folder / "report.json").write_text(json.dumps({
                "function": "formSetCfm", "dynamic_queue": [{"chain_index": 0}]}))
            (folder / "auto-loop.json").write_text(json.dumps({
                "status": "positive", "dynamic_verdicts": {"dynamic_crash": 1},
                "positive_chains": [{"chain_index": 0}], "dynamic_ran": True,
                "environment": {"profile": "ac15-httpd"}}))
            truth = Path(tmp) / "truth.json"
            truth.write_text(json.dumps({"functions": {"formsetcfm": []}}))
            with mock.patch.object(auto_batch.auto_loop, "run_for_folder") as run:
                summary = auto_batch.run_batch(
                    root, rootfs=tmp, truth_path=truth, resume=True,
                    log=lambda *a: None)
            run.assert_not_called()
            self.assertTrue(summary["records"][0]["resumed"])
            self.assertEqual(summary["records"][0]["status"], "positive")
            self.assertEqual(summary["truth"]["recall_on_tested_truth"], 1.0)

    def test_truth_error_does_not_discard_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            folder = root / "C0001"
            folder.mkdir(parents=True)
            (folder / "report.json").write_text(json.dumps({
                "function": "formSetCfm", "dynamic_queue": []}))
            summary = auto_batch.run_batch(
                root, rootfs=tmp, truth_path=Path(tmp) / "missing.json",
                log=lambda *a: None)
            self.assertEqual(len(summary["records"]), 1)
            self.assertIn("truth_error", summary)
            self.assertTrue((root / "auto-batch-summary.json").is_file())

    def _review_report(self, mapping_status="found"):
        return {
            "function": "fromSetWirelessRepeat",
            "address": "0x45d628",
            "flow": {"chains": [{
                "source": {"api": "websGetVar", "kind": "external_direct",
                           "source_param": "wifi_chkHz"},
                "sink": {"api": "sprintf", "wrapper": "sub_45C134",
                         "sink_category": "bof", "via": "Var"},
                "guard": "v7 = websGetVar(a1, \"wl_mode\", \"ap\");",
                "memory_write": {"destination": {"name": "v7"}}}]},
            "keep": {"function": "fromSetWirelessRepeat",
                     "address": "0x45d628", "decision": "review",
                     "keep_count": 1, "confirmed": False,
                     "chains": [{"chain_index": 0, "decision": "keep"}]},
            "endpoints": [{
                "endpoint": "WifiExtraSet",
                "handler": "fromSetWirelessRepeat",
                "handler_address": "0x45d628",
                "method": "registration",
                "mapping_status": mapping_status}],
            "dynamic_queue": [],
        }

    def _review_only_report(self, source_kind="external_direct"):
        report = self._review_report()
        report["flow"]["chains"][0]["source"]["kind"] = source_kind
        report["keep"].update({
            "keep_count": 0,
            "review_count": 1,
            "representative_chain": 0,
            "chains": [{"chain_index": 0, "decision": "review"}],
        })
        return report

    def test_review_candidate_requires_found_endpoint(self):
        self.assertTrue(auto_batch.review_candidate(self._review_report()))
        self.assertFalse(auto_batch.review_candidate(
            self._review_report(mapping_status="candidate")))
        report = self._review_report()
        report["keep"]["decision"] = "keep"
        self.assertFalse(auto_batch.review_candidate(report))

    def test_review_only_chain_with_found_endpoint_is_dynamic_candidate(self):
        self.assertTrue(auto_batch.review_candidate(
            self._review_only_report()))
        self.assertFalse(auto_batch.review_candidate(
            self._review_only_report("configuration_unverified")))
        report = self._review_only_report()
        report["endpoints"][0]["mapping_status"] = "candidate"
        self.assertFalse(auto_batch.review_candidate(report))

    def test_review_candidate_without_endpoint_does_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            folder = root / "C0004"
            folder.mkdir(parents=True)
            report = self._review_report()
            report["endpoints"] = []
            (folder / "report.json").write_text(json.dumps(report))
            with mock.patch.object(auto_batch.auto_loop, "run_for_folder") as run:
                summary = auto_batch.run_batch(
                    root, rootfs=tmp, log=lambda *a: None)
            run.assert_not_called()
            self.assertEqual(summary["records"][0]["status"],
                             "skipped_no_queue")

    def test_review_candidate_with_endpoint_runs_with_review_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            folder = root / "C0004"
            folder.mkdir(parents=True)
            (folder / "report.json").write_text(
                json.dumps(self._review_report()))
            with mock.patch.object(auto_batch.auto_loop, "run_for_folder",
                                   return_value={
                                       "status": "no_positive",
                                       "dynamic_verdicts": {
                                           "dynamic_no_crash": 1},
                                       "positive_chains": [],
                                       "dynamic_ran": True,
                                       "environment": {}}) as run:
                summary = auto_batch.run_batch(
                    root, rootfs=tmp, log=lambda *a: None)
            self.assertTrue(run.call_args.kwargs["dynamic_kwargs"]
                            .get("review_queue"))
            record = summary["records"][0]
            self.assertEqual(record["status"], "no_positive")
            self.assertEqual(record["queue_source"], "review-candidate")
            self.assertEqual(record["queue_chains"], 1)

    def _helper_report(self):
        source = {
            "api": "websGetVar", "kind": "external_input_candidate",
            "arguments": ["(int)a1", '"list"', "(int)&unk_4DC3AC"],
            "location": {"function": "fromSetIpMacBind",
                         "function_address": "0x48ea68"},
        }
        return {
            "function": "sub_48E628", "address": "0x48e628",
            "flow": {"chains": [
                {"source": source,
                 "sink": {"api": "strcpy", "arguments": ["v4", "*a2"],
                          "argument_index": 1, "via": "a2",
                          "sink_category": "bof"},
                 "guard": "", "memory_write": {
                     "destination": {"name": "v4", "capacity_bytes": 128}}},
                {"source": source,
                 "sink": {"api": "sprintf", "arguments": [
                     "v6", '"%s;%s;0"', "(const char *)v8",
                     "(const char *)v7"], "argument_index": 2,
                     "via": "v8", "sink_category": "bof"},
                 "guard": "", "memory_write": {
                     "destination": {"name": "v6", "capacity_bytes": 128}}},
            ]},
            "keep": {"function": "sub_48E628", "address": "0x48e628",
                     "decision": "filtered",
                     "filter_reason": "not-form/from-handler-and-no-endpoint",
                     "keep_count": 2,
                     "chains": [{"chain_index": 0, "decision": "keep"},
                                {"chain_index": 1, "decision": "keep"}]},
            "endpoints": [], "dynamic_queue": [],
        }

    def _caller_endpoints(self):
        return [{
            "endpoint": "SetIpMacBind", "handler": "fromSetIpMacBind",
            "handler_address": None, "method": "registration",
            "mapping_status": "candidate",
            "evidence": {"code": (
                'websFormDefine((int)"SetIpMacBind", '
                "(int)fromSetIpMacBind)")},
        }]

    def test_helper_candidate_requires_caller_registration_and_filter_reason(self):
        report = self._helper_report()
        self.assertTrue(auto_batch.helper_candidate(
            report, self._caller_endpoints()))
        self.assertFalse(auto_batch.helper_candidate(report, []))
        other = self._caller_endpoints()
        other[0]["handler"] = "otherHandler"
        self.assertFalse(auto_batch.helper_candidate(report, other))
        guessed = self._caller_endpoints()
        guessed[0]["mapping_status"] = "guessed"
        self.assertFalse(auto_batch.helper_candidate(report, guessed))
        report["keep"]["filter_reason"] = "read-only-getter"
        self.assertFalse(auto_batch.helper_candidate(
            report, self._caller_endpoints()))

    def test_filtered_helper_reaches_auto_loop_with_firmware_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "reports"
            helper = root / "C0017"
            donor = root / "C0001"
            helper.mkdir(parents=True)
            donor.mkdir(parents=True)
            (helper / "report.json").write_text(
                json.dumps(self._helper_report()))
            (donor / "report.json").write_text(json.dumps({
                "function": "formSetPPTPServer",
                "dynamic_queue": [], "keep": {},
                "endpoints": self._caller_endpoints()}))
            with mock.patch.object(auto_batch.auto_loop, "run_for_folder",
                                   return_value={
                                       "status": "positive",
                                       "dynamic_verdicts": {
                                           "dynamic_crash": 1},
                                       "positive_chains": [],
                                       "dynamic_ran": True,
                                       "environment": {}}) as run:
                summary = auto_batch.run_batch(
                    root, rootfs=tmp, log=lambda *a: None)
            self.assertEqual(run.call_count, 1)
            kwargs = run.call_args.kwargs["dynamic_kwargs"]
            self.assertTrue(kwargs["caller_queue"])
            self.assertEqual(len(kwargs["firmware_endpoints"]), 1)
            by = {r["function"]: r for r in summary["records"]}
            self.assertEqual(by["sub_48E628"]["status"], "positive")
            self.assertEqual(by["sub_48E628"]["queue_source"],
                             "caller-endpoint-helper")
            self.assertEqual(by["sub_48E628"]["queue_chains"], 2)
            self.assertEqual(by["formSetPPTPServer"]["status"],
                             "skipped_no_queue")


if __name__ == "__main__":
    unittest.main()

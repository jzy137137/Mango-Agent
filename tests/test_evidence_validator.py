import json
import tempfile
import unittest
from pathlib import Path

from mango.dynamic import dynamic_rules
from mango.dynamic.evidence_validator import (
    evaluate_truth,
    validate_batch_result,
    validate_dynamic,
    validate_path,
    validate_pipeline_result,
)


def _dynamic(rows_per_chain, *, control="no-crash", env_broken=False,
             measurements=None):
    results = []
    for index, rows in enumerate(rows_per_chain):
        results.append({
            "chain_index": index,
            "function": "f",
            "verdict": dynamic_rules.chain_verdict(
                rows, env_broken=env_broken, control_status=control),
            "rows": rows,
        })
    summary = dynamic_rules.summarize(
        results, {"status": control}, env_broken)
    return dict(summary, schema="mango-dynamic/1", results=results,
                control={"status": control},
                measurements=measurements or {})


def _record(function="f", *, status="positive", crash=1, no_crash=0):
    return {
        "folder": "C0001",
        "function": function,
        "status": status,
        "dynamic_verdicts": {
            "dynamic_confirmed": 0,
            "dynamic_crash": crash,
            "dynamic_unverified": 0,
            "dynamic_no_crash": no_crash,
        },
        "positive_chains": ([{"chain_index": 0, "function": function,
                              "verdict": "dynamic_crash"}] if crash else []),
        "dynamic_ran": True,
        "dynamic_profile": None,
        "dynamic_support_profile_enabled": False,
        "coverage_ran": False,
        "coverage_positive_chains": [],
    }


def _strict_meta(**overrides):
    meta = {
        "support_profile_used": False,
        "runtime_profiles_used": 0,
        "profile_assisted": False,
        "runtime_assisted": False,
        "auto_hints_used": False,
        "hints": 0,
        "hints_source": None,
        "dynamic_support_profile_enabled": False,
        "dynamic_profiles_used": [],
    }
    meta.update(overrides)
    return meta


def _pipeline_result(records, **meta_overrides):
    positive = [record["function"] for record in records
                if record.get("status") == "positive"]
    return {
        "schema": "mango-new-firmware/1",
        "stage": "dynamic_done",
        "records": records,
        "positive_functions": positive,
        "record_count": len(records),
        "positive_count": len(positive),
        "pipeline": _strict_meta(**meta_overrides),
    }


class TestDynamicEvidenceValidator(unittest.TestCase):
    def test_crash_evidence_passes(self):
        result = _dynamic([[
            {"result": {"status": "no-crash"}},
            {"result": {"status": "crash", "signal": "SIGSEGV",
                        "child_crash": True}},
        ]], measurements={
            "external_service": True, "one_shot": False,
            "child_signal_monitor": True})
        report = validate_dynamic(result)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["checked"]["positive"], 1)

    def test_external_service_without_child_monitor_warns(self):
        result = _dynamic([[{"result": {"status": "no-crash"}}]],
                          measurements={"external_service": True,
                                        "child_signal_monitor": False})
        report = validate_dynamic(result)
        self.assertTrue(report["ok"], report["errors"])
        self.assertTrue(any("child_signal_monitor" in warning
                            for warning in report["warnings"]))

    def test_no_crash_claim_without_clean_control_is_rejected(self):
        result = _dynamic([[{"result": {"status": "no-crash"}}]],
                          control="crash", env_broken=True)
        result["results"][0]["verdict"] = "dynamic_no_crash"
        report = validate_dynamic(result)
        self.assertFalse(report["ok"])

    def test_auth_required_control_is_non_crashing(self):
        result = _dynamic([[{"result": {"status": "no-crash"}}]],
                          control="auth-required")
        report = validate_dynamic(result)
        self.assertTrue(report["ok"], report["errors"])

    def test_positive_without_crash_verdict_is_rejected(self):
        result = _dynamic([[{"result": {"status": "no-crash"}}]])
        result["results"][0]["verdict"] = "dynamic_crash"
        result["verdicts"] = {
            "dynamic_confirmed": 0, "dynamic_crash": 1,
            "dynamic_unverified": 0, "dynamic_no_crash": 0}
        result["positive"] = 1
        report = validate_dynamic(result)
        self.assertFalse(report["ok"])


class TestPipelineEvidenceValidator(unittest.TestCase):
    def test_strict_pipeline_with_dynamic_audit_is_blind_and_valid(self):
        report = validate_pipeline_result(_pipeline_result([_record()]))
        self.assertTrue(report["ok"], report["errors"])
        checked = report["checked"]
        self.assertTrue(checked["blind_evidence"])
        self.assertFalse(checked["profile_assisted"])
        self.assertEqual(checked["runtime_profiles_used"], 0)
        self.assertFalse(checked["auto_hints_used"])
        self.assertIs(checked["dynamic_support_profile_enabled"], False)

    def test_runtime_assisted_metadata_is_flagged(self):
        report = validate_pipeline_result(_pipeline_result(
            [_record()], runtime_assisted=True))
        self.assertTrue(report["ok"], report["errors"])
        self.assertTrue(report["checked"]["runtime_assisted"])
        self.assertFalse(report["checked"]["blind_evidence"])
        self.assertTrue(any("runtime-assisted" in warning
                            for warning in report["warnings"]))

    def test_strict_pipeline_without_dynamic_audit_is_rejected(self):
        result = _pipeline_result([_record()])
        result["records"][0].pop("dynamic_support_profile_enabled")
        report = validate_pipeline_result(result)
        self.assertFalse(report["ok"])
        self.assertTrue(any("lacks proof" in error
                            for error in report["errors"]))

    def test_strict_pipeline_with_dynamic_profile_leak_is_rejected(self):
        result = _pipeline_result([_record()])
        result["records"][0]["dynamic_profile"] = "ac20-httpd"
        result["records"][0]["dynamic_support_profile_enabled"] = True
        report = validate_pipeline_result(result)
        self.assertFalse(report["ok"])
        self.assertTrue(any("used dynamic support profile" in error
                            for error in report["errors"]))

    def test_coverage_positive_is_valid_and_counted_by_truth(self):
        record = _record("a", status="positive", crash=0, no_crash=1)
        record["coverage_ran"] = True
        record["coverage_positive_chains"] = [{
            "chain_index": 0, "function": "a",
            "verdict": "coverage_crash", "source": "coverage_feedback"}]
        record["positive_chains"] = list(record["coverage_positive_chains"])
        report = validate_pipeline_result(_pipeline_result([record]))
        self.assertTrue(report["ok"], report["errors"])
        metrics = evaluate_truth([record], {"functions": {"a": []}})
        self.assertEqual(metrics["tp"], 1)
        self.assertEqual(metrics["recall"], 1.0)

    def test_profile_flag_mismatch_is_rejected(self):
        result = {
            "schema": "mango-new-firmware/1",
            "stage": "dynamic_done",
            "records": [_record()],
            "positive_functions": ["f"],
            "record_count": 1,
            "positive_count": 1,
            "pipeline": {
                "support_profile_used": True,
                "runtime_profiles_used": 0,
                "profile_assisted": False,
                "auto_hints_used": False,
                "hints": 0,
                "hints_source": None,
            },
        }
        report = validate_pipeline_result(result)
        self.assertFalse(report["ok"])
        self.assertTrue(any("profile_assisted" in error
                            for error in report["errors"]))

    def test_auto_hints_flag_without_hints_is_rejected(self):
        result = {
            "schema": "mango-new-firmware/1",
            "stage": "dynamic_done",
            "records": [_record()],
            "positive_functions": ["f"],
            "record_count": 1,
            "positive_count": 1,
            "pipeline": {
                "support_profile_used": False,
                "runtime_profiles_used": 0,
                "profile_assisted": False,
                "auto_hints_used": True,
                "hints": 0,
                "hints_source": None,
            },
        }
        report = validate_pipeline_result(result)
        self.assertFalse(report["ok"])
        self.assertTrue(any("auto_hints_used" in error
                            for error in report["errors"]))

    def test_positive_count_mismatch_is_rejected(self):
        result = {
            "schema": "mango-new-firmware/1",
            "stage": "dynamic_done",
            "records": [_record(no_crash=1, crash=0, status="no_positive")],
            "positive_functions": ["f"],
            "record_count": 1,
            "positive_count": 1,
            "pipeline": {
                "support_profile_used": False,
                "runtime_profiles_used": 0,
                "profile_assisted": False,
                "auto_hints_used": False,
                "hints": 0,
                "hints_source": None,
            },
        }
        report = validate_pipeline_result(result)
        self.assertFalse(report["ok"])


class TestBatchEvidenceValidator(unittest.TestCase):
    def test_old_style_status_positive_without_crash_is_flagged(self):
        result = {
            "schema": "mango-auto-batch/1",
            "records": [
                {"folder": "C0001", "function": "f", "status": "positive",
                 "dynamic_ran": True,
                 "dynamic_verdicts": {
                     "dynamic_confirmed": 0, "dynamic_crash": 0,
                     "dynamic_unverified": 0, "dynamic_no_crash": 2}},
            ],
        }
        report = validate_batch_result(result)
        self.assertFalse(report["ok"])
        self.assertTrue(any("status=positive" in error
                            for error in report["errors"]))


class TestTruthEvaluation(unittest.TestCase):
    def test_recall_ignores_status_positive_without_crash(self):
        records = [
            _record("a"),
            _record("b", status="positive", crash=0, no_crash=2),
        ]
        truth = {"functions": {"a": [], "b": []}}
        metrics = evaluate_truth(records, truth)
        self.assertEqual(metrics["tested_truth"], 2)
        self.assertEqual(metrics["tp"], 1)
        self.assertEqual(metrics["fn"], 1)
        self.assertEqual(metrics["recall"], 0.5)
        self.assertIsNone(metrics["precision"])
        self.assertIn("no negative truth", metrics["precision_reason"])

    def test_precision_requires_negative_truth(self):
        records = [_record("a"), _record("c")]
        truth = {"functions": {"a": []}}
        metrics = evaluate_truth(records, truth, negatives=["c"])
        self.assertEqual(metrics["recall"], 1.0)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["false_positives"], ["c"])

    def test_precision_is_none_when_predictions_are_unlabeled(self):
        records = [_record("a"), _record("c")]
        truth = {"functions": {"a": []}}
        metrics = evaluate_truth(records, truth)
        self.assertEqual(metrics["unlabeled_predictions"], ["c"])
        self.assertIsNone(metrics["precision"])

    def test_skipped_no_queue_records_are_not_tested_truth(self):
        records = [
            _record("a"),
            {"function": "b", "status": "skipped_no_queue",
             "folder": "C0002", "dynamic_verdicts": None},
        ]
        truth = {"functions": {"a": [], "b": []}}
        metrics = evaluate_truth(records, truth)
        self.assertEqual(metrics["tested_truth"], 1)
        self.assertEqual(metrics["tp"], 1)
        self.assertEqual(metrics["recall"], 1.0)
        self.assertIn("b", metrics["truth_untested"])


if __name__ == "__main__":
    unittest.main()

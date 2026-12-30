"""Validate dynamic evidence and compute truth-based metrics honestly.

The validator is intentionally read-only.  It recomputes dynamic verdicts,
record/positive counts and profile/blind metadata from the evidence itself, so
a run cannot claim ``dynamic_crash`` / ``positive`` without matching row
evidence, and a blind run cannot silently carry a profile or auto-hint file.

Truth-based metrics are separate from a run: recall needs a positive truth
set, and precision needs a negative truth set.  If negatives are missing,
precision is reported as ``None`` with a reason instead of being fabricated.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .dynamic_rules import CHAIN_VERDICTS, STATUSES, chain_verdict

POSITIVE_VERDICTS = ("dynamic_crash", "dynamic_confirmed")
COVERAGE_VERDICT = "coverage_crash"


def _norm(value) -> str:
    return str(value or "").strip().lower()


def _count(mapping, key) -> int:
    try:
        return int((mapping or {}).get(key, 0) or 0)
    except (TypeError, ValueError):
        return 0


def _new_report(schema: str = "") -> dict:
    return {"ok": True, "schema": schema, "errors": [], "warnings": [],
            "checked": {}}


def _error(report: dict, message: str) -> None:
    report["ok"] = False
    report["errors"].append(message)


def _warning(report: dict, message: str) -> None:
    report["warnings"].append(message)


def _crash_evidence(row: dict) -> bool:
    result = row.get("result") or {}
    return bool(result.get("signal") or result.get("child_crash")
                or result.get("exit") is not None)


def validate_dynamic(result: dict) -> dict:
    """Validate one ``mango-dynamic/1`` result."""
    report = _new_report("mango-dynamic/1")
    if not isinstance(result, dict) or result.get("schema") != "mango-dynamic/1":
        _error(report, "not a mango-dynamic/1 result")
        return report
    results = result.get("results")
    if not isinstance(results, list) or not results:
        _error(report, "dynamic result has no chain results")
        return report

    control = result.get("control")
    control_status = (control.get("status") if isinstance(control, dict)
                      else control) or ""
    env_broken = bool(result.get("env_broken"))
    if control_status == "crash" and not env_broken:
        _error(report, "control crashed but env_broken is false")
    if env_broken and control_status != "crash":
        _warning(report, f"env_broken is true but control status is {control_status!r}")

    status_counts: dict[str, int] = {}
    verdict_counts = {name: 0 for name in CHAIN_VERDICTS}
    for index, item in enumerate(results):
        if not isinstance(item, dict):
            _error(report, f"chain {index} is not an object")
            continue
        rows = item.get("rows")
        if not isinstance(rows, list) or not rows:
            _error(report, f"chain {index} has no request rows")
            continue
        verdict = item.get("verdict")
        if verdict not in CHAIN_VERDICTS:
            _error(report, f"chain {index} has unknown verdict {verdict!r}")
            continue
        verdict_counts[verdict] += 1
        for row in rows:
            result_row = row.get("result") if isinstance(row, dict) else {}
            status = str((result_row or {}).get("status") or "")
            status_counts[status] = status_counts.get(status, 0) + 1
            if status not in STATUSES:
                _error(report, f"chain {index} has unknown row status {status!r}")
        expected = chain_verdict(rows, env_broken=env_broken,
                                 control_status=control_status)
        if expected != verdict:
            _error(report, f"chain {index} verdict {verdict!r} but rows imply "
                           f"{expected!r}")
        if verdict == "dynamic_crash":
            crashes = [row for row in rows
                       if (row.get("result") or {}).get("status") == "crash"]
            if not crashes:
                _error(report, f"chain {index} claims dynamic_crash without a "
                               "crash row")
            elif not any(_crash_evidence(row) for row in crashes):
                _warning(report, f"chain {index} crash row has no signal/"
                                 "child_crash/exit detail")
        if verdict == "dynamic_no_crash":
            if control_status not in ("no-crash", "auth-required"):
                _error(report, f"chain {index} claims dynamic_no_crash but "
                               f"control status is {control_status!r}")
            notes = [row for row in rows
                     if (row.get("result") or {}).get("note")]
            if notes:
                _error(report, f"chain {index} claims dynamic_no_crash despite "
                               "error-page/no-entry notes")

    reported_counts = result.get("counts") or {}
    for status, actual in status_counts.items():
        if _count(reported_counts, status) != actual:
            _error(report, f"counts[{status!r}]={reported_counts.get(status)} "
                           f"but rows sum to {actual}")
    for status, value in reported_counts.items():
        if status not in status_counts and _count(reported_counts, status):
            _error(report, f"counts[{status!r}] is {value} but no rows have it")

    reported_verdicts = result.get("verdicts") or {}
    for verdict, actual in verdict_counts.items():
        if _count(reported_verdicts, verdict) != actual:
            _error(report, f"verdicts[{verdict!r}]="
                           f"{reported_verdicts.get(verdict)} but chains sum to "
                           f"{actual}")
    expected_positive = sum(verdict_counts[name] for name in POSITIVE_VERDICTS)
    if result.get("positive") != expected_positive:
        _error(report, f"positive={result.get('positive')} but positive verdicts "
                       f"sum to {expected_positive}")
    if result.get("chains") not in (None, len(results)):
        _error(report, f"chains={result.get('chains')} but results has "
                       f"{len(results)} chains")

    measurements = result.get("measurements") or {}
    if measurements.get("external_service") and measurements.get("one_shot"):
        _error(report, "external_service and one_shot cannot both be true")
    if (measurements.get("external_service")
            and not measurements.get("child_signal_monitor")):
        _warning(report, "external service without child_signal_monitor can "
                         "under-report child-process crashes")
    if (measurements.get("one_shot")
            and control_status not in ("no-crash", "auth-required")):
        _warning(report, "one_shot run has an unusual control status")

    report["checked"] = {
        "chains": len(results),
        "verdicts": verdict_counts,
        "statuses": status_counts,
        "positive": expected_positive,
        "control": control_status,
        "env_broken": env_broken,
    }
    return report


def _validate_record_dynamic(report: dict, index: int, record: dict,
                             *, require_positive_chains: bool) -> None:
    function = record.get("function") or record.get("folder") or f"#{index}"
    status = record.get("status")
    verdicts = record.get("dynamic_verdicts")
    if not isinstance(verdicts, dict):
        if status == "positive":
            _error(report, f"{function}: status=positive without "
                           "dynamic_verdicts")
        return
    dynamic_positive = sum(_count(verdicts, name)
                           for name in POSITIVE_VERDICTS)
    coverage_chains = record.get("coverage_positive_chains") or []
    if not isinstance(coverage_chains, list):
        _error(report, f"{function}: coverage_positive_chains is not a list")
        coverage_chains = []
    coverage_positive = 0
    for chain in coverage_chains:
        if not isinstance(chain, dict):
            _error(report, f"{function}: coverage_positive_chains entry is "
                           "not an object")
            continue
        if chain.get("verdict") != COVERAGE_VERDICT:
            _error(report, f"{function}: coverage_positive_chains contains "
                           f"verdict {chain.get('verdict')!r}")
        else:
            coverage_positive += 1
    total_positive = dynamic_positive + coverage_positive
    if record.get("dynamic_ran") and status == "positive" and total_positive <= 0:
        _error(report, f"{function}: status=positive but no dynamic_crash/"
                       "dynamic_confirmed/coverage_crash verdict")
    if record.get("dynamic_ran") and status == "no_positive" and total_positive > 0:
        _error(report, f"{function}: status=no_positive but dynamic_verdicts "
                       f"or coverage has {total_positive} positive verdict(s)")
    chains = record.get("positive_chains")
    if chains is not None and not isinstance(chains, list):
        _error(report, f"{function}: positive_chains is not a list")
        return
    coverage_in_chains = 0
    for chain in chains or []:
        verdict = (chain or {}).get("verdict")
        if verdict == COVERAGE_VERDICT:
            coverage_in_chains += 1
        elif verdict is not None and verdict not in POSITIVE_VERDICTS:
            _error(report, f"{function}: positive_chains contains non-positive "
                           f"verdict {verdict!r}")
    if (require_positive_chains and status == "positive"
            and record.get("dynamic_ran") and not (chains or [])):
        _error(report, f"{function}: positive record has no positive_chains")
    if coverage_positive != coverage_in_chains:
        _error(report, f"{function}: coverage_positive_chains has "
                       f"{coverage_positive} entries but positive_chains has "
                       f"{coverage_in_chains} coverage_crash entries")
    if (status == "positive" and record.get("dynamic_ran")
            and len(chains or []) > total_positive):
        _error(report, f"{function}: {len(chains or [])} positive_chains but "
                       f"only {total_positive} positive verdict(s)")


def _validate_pipeline_metadata(report: dict, result: dict,
                                directory: Path | None) -> None:
    meta = result.get("pipeline")
    if not isinstance(meta, dict):
        _warning(report, "pipeline metadata is missing; assisted/blind status "
                         "cannot be verified")
        return
    support_used = bool(meta.get("support_profile_used"))
    runtime_used = _count(meta, "runtime_profiles_used")
    dynamic_profiles = [str(name) for name in
                        (meta.get("dynamic_profiles_used") or []) if name]
    dynamic_enabled = meta.get("dynamic_support_profile_enabled")
    assisted = bool(meta.get("profile_assisted"))
    runtime_assisted = meta.get("runtime_assisted")
    if runtime_assisted is not None and not isinstance(runtime_assisted, bool):
        _error(report, "runtime_assisted must be a boolean when present")
        runtime_assisted = None
    auto_hints = bool(meta.get("auto_hints_used"))
    hints_count = _count(meta, "hints")
    hints_source = meta.get("hints_source")
    if assisted != (support_used or runtime_used > 0
                    or bool(dynamic_profiles)):
        _error(report, "profile_assisted is inconsistent with support_profile_"
                       "used/runtime_profiles_used/dynamic_profiles_used")
    if dynamic_profiles:
        _warning(report, "dynamic stage used support profile(s): "
                         + ", ".join(dynamic_profiles))
    if dynamic_enabled is not False:
        _warning(report, "dynamic-stage support-profile disabling is not "
                         "recorded as false; cannot prove a profile-less "
                         "dynamic stage")
    if auto_hints and not (hints_count > 0 or hints_source):
        _error(report, "auto_hints_used=true but hints/hints_source is empty")
    if auto_hints is False and hints_source:
        _error(report, "auto_hints_used=false but hints_source is set")
    if hints_count > 0 and not auto_hints and not hints_source:
        _warning(report, "hints were supplied explicitly (not auto hints); this "
                         "is not a no-hints blind run")
    if runtime_assisted:
        _warning(report, "runtime-assisted host assets or LD_PRELOAD were "
                         "used; this is not a runtime-independent run")

    if directory is not None:
        staged_path = directory / "staged.json"
        if staged_path.is_file():
            try:
                staged = json.loads(staged_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                _error(report, f"staged.json unreadable: {exc}")
                staged = None
            if isinstance(staged, dict):
                staged_support = bool(staged.get("support_profile"))
                if staged_support != support_used:
                    _error(report, "support_profile_used does not match staged."
                                   "json support_profile")
                staged_runtime = len(
                    (staged.get("briefing") or {}).get("runtime_profiles") or [])
                if staged_runtime != runtime_used:
                    _error(report, "runtime_profiles_used does not match staged."
                                   "json briefing.runtime_profiles")
        hints_path = directory / "hints.json"
        if hints_path.is_file():
            try:
                hints = json.loads(hints_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                _error(report, f"hints.json unreadable: {exc}")
                hints = None
            if isinstance(hints, list) and len(hints) != hints_count:
                _error(report, "pipeline hints count does not match hints.json")
    report["checked"]["profile_assisted"] = assisted
    report["checked"]["runtime_assisted"] = runtime_assisted
    report["checked"]["support_profile_used"] = support_used
    report["checked"]["runtime_profiles_used"] = runtime_used
    report["checked"]["dynamic_support_profile_enabled"] = dynamic_enabled
    report["checked"]["dynamic_profiles_used"] = dynamic_profiles
    report["checked"]["auto_hints_used"] = auto_hints
    report["checked"]["hints_count"] = hints_count
    report["checked"]["hints_source"] = hints_source
    report["checked"]["blind_evidence"] = bool(
        not assisted and not runtime_assisted and not auto_hints
        and hints_count == 0
        and not hints_source and dynamic_enabled is False
        and not dynamic_profiles)


def validate_pipeline_result(result: dict, *, directory: Path | None = None) -> dict:
    """Validate a ``mango-new-firmware/1`` pipeline result."""
    report = _new_report("mango-new-firmware/1")
    if not isinstance(result, dict) or result.get("schema") != "mango-new-firmware/1":
        _error(report, "not a mango-new-firmware/1 result")
        return report
    _validate_pipeline_metadata(report, result, directory)
    stage = result.get("stage")
    report["checked"]["stage"] = stage
    if stage != "dynamic_done":
        _warning(report, f"stage is {stage!r}; no completed dynamic records to "
                         "validate")
        return report
    records = result.get("records")
    if not isinstance(records, list) or not records:
        _error(report, "dynamic_done result has no records")
        return report
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            _error(report, f"record {index} is not an object")
            continue
        _validate_record_dynamic(report, index, record,
                                 require_positive_chains=True)
    meta = result.get("pipeline")
    if isinstance(meta, dict) and not report["checked"].get("profile_assisted"):
        for index, record in enumerate(records):
            if not isinstance(record, dict):
                continue
            if record.get("dynamic_support_profile_enabled") is not False:
                _error(report, f"record {index} lacks proof that dynamic-stage "
                               "support-profile matching was disabled")
            if record.get("dynamic_profile"):
                _error(report, f"record {index} used dynamic support profile "
                               f"{record['dynamic_profile']!r} although "
                               "profile_assisted=false")
    derived_positive = [record.get("function") for record in records
                        if isinstance(record, dict)
                        and record.get("status") == "positive"]
    reported_positive = result.get("positive_functions") or []
    if set(derived_positive) != set(reported_positive):
        _error(report, "positive_functions does not match records with "
                       "status=positive")
    if result.get("record_count") != len(records):
        _error(report, f"record_count={result.get('record_count')} but records "
                       f"has {len(records)}")
    if result.get("positive_count") != len(derived_positive):
        _error(report, f"positive_count={result.get('positive_count')} but "
                       f"status=positive records count to {len(derived_positive)}")
    report["checked"]["record_count"] = len(records)
    report["checked"]["positive_count"] = len(derived_positive)
    if result.get("note"):
        report["checked"]["note"] = result["note"]
    return report


def validate_batch_result(result: dict) -> dict:
    """Validate an ``mango-auto-batch/1`` summary (dynamic records only)."""
    report = _new_report("mango-auto-batch/1")
    if not isinstance(result, dict) or result.get("schema") != "mango-auto-batch/1":
        _error(report, "not a mango-auto-batch/1 result")
        return report
    records = result.get("records")
    if not isinstance(records, list):
        _error(report, "batch result has no records list")
        return report
    for index, record in enumerate(records):
        if isinstance(record, dict):
            _validate_record_dynamic(report, index, record,
                                     require_positive_chains=False)
    report["checked"]["record_count"] = len(records)
    return report


_CANDIDATES = ("result.json", "batch-summary.json", "case-result.json",
               "dynamic.json")


def validate_path(path: str | Path) -> dict:
    """Validate a result directory or an explicit JSON evidence file."""
    p = Path(path)
    directory = None
    if p.is_dir():
        directory = p
        result_path = next((p / name for name in _CANDIDATES
                            if (p / name).is_file()), None)
        if result_path is None:
            report = _new_report()
            _error(report, f"no known evidence JSON in {p}")
            return report
    else:
        result_path = p
        if p.name in _CANDIDATES:
            directory = p.parent
    try:
        result = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        report = _new_report()
        _error(report, f"cannot read {result_path}: {exc}")
        return report
    schema = result.get("schema") if isinstance(result, dict) else ""
    if schema == "mango-dynamic/1":
        report = validate_dynamic(result)
    elif schema == "mango-new-firmware/1":
        report = validate_pipeline_result(result, directory=directory)
    elif schema == "mango-auto-batch/1":
        report = validate_batch_result(result)
    else:
        report = _new_report(str(schema))
        _error(report, f"unsupported schema {schema!r}")
    report["result_path"] = str(result_path)
    return report


def _truth_names(value) -> set[str]:
    if isinstance(value, dict):
        return {_norm(name) for name in value}
    return {_norm(name) for name in (value or [])}


def _record_detected(record: dict) -> bool:
    verdicts = record.get("dynamic_verdicts")
    if isinstance(verdicts, dict):
        if sum(_count(verdicts, name)
               for name in POSITIVE_VERDICTS) > 0:
            return True
    coverage = record.get("coverage_positive_chains") or []
    if any(isinstance(chain, dict)
           and chain.get("verdict") == COVERAGE_VERDICT
           for chain in coverage):
        return True
    return record.get("status") == "positive" and not isinstance(verdicts, dict)


def _record_tested(record: dict) -> bool:
    """A skipped/no-queue record is not a tested truth function."""
    if isinstance(record.get("dynamic_verdicts"), dict):
        return True
    if record.get("dynamic_ran") or record.get("method") == "scenario":
        return True
    return record.get("status") in ("positive", "no_positive")


def evaluate_truth(records, truth: dict, *,
                   negatives=None) -> dict:
    """Compute strict truth recall and, only with negatives, precision.

    Detected positives use ``dynamic_crash`` / ``dynamic_confirmed`` when
    dynamic_verdicts are present; scenario records without dynamic_verdicts
    fall back to ``status == positive``.  ``status`` alone never substitutes
    for a positive dynamic verdict in a dynamic run.
    """
    if isinstance(records, dict):
        records = records.get("records") or []
    positive_truth = _truth_names(truth.get("functions") if truth else None)
    negative_set = None
    if negatives is not None:
        negative_set = _truth_names(negatives)
    elif truth and (truth.get("negatives") is not None
                    or truth.get("negative_functions") is not None):
        negative_set = _truth_names(truth.get("negatives")
                                    if truth.get("negatives") is not None
                                    else truth.get("negative_functions"))
    by_name = {}
    for record in records or []:
        name = _norm(record.get("function") or record.get("folder"))
        if name:
            by_name[name] = record
    tested = {name for name in positive_truth
              if name in by_name and _record_tested(by_name[name])}
    tp = sorted(name for name in tested
                if _record_detected(by_name[name]))
    fn = sorted(tested - set(tp))
    detected_all = sorted(name for name, record in by_name.items()
                          if _record_tested(record) and _record_detected(record))
    unlabeled_predictions = sorted(
        name for name in detected_all
        if name not in positive_truth
        and (negative_set is None or name not in negative_set))
    recall = round(len(tp) / len(tested), 4) if tested else None
    precision = None
    precision_reason = "no negative truth supplied"
    false_positives = []
    if negative_set is not None:
        tested_negatives = negative_set & set(by_name)
        false_positives = sorted(name for name in tested_negatives
                                 if _record_detected(by_name[name]))
        detected_labeled = len(tp) + len(false_positives)
        if unlabeled_predictions:
            precision_reason = ("predicted positives outside positive/negative "
                                "truth are unlabeled")
        elif not tested_negatives:
            precision_reason = "negative truth has no tested records"
        elif detected_labeled == 0:
            precision_reason = "no predicted positives to score"
        else:
            precision = round(len(tp) / detected_labeled, 4)
            precision_reason = "computed from provided negative truth"
    return {
        "positive_truth": len(positive_truth),
        "tested_truth": len(tested),
        "tp": len(tp),
        "fn": len(fn),
        "recall": recall,
        "precision": precision,
        "precision_reason": precision_reason,
        "false_positives": false_positives,
        "missing": fn,
        "unlabeled_predictions": unlabeled_predictions,
        "truth_untested": sorted(positive_truth - tested),
        "negative_truth": (len(negative_set) if negative_set is not None
                           else None),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate dynamic evidence / evaluate truth honestly")
    sub = parser.add_subparsers(dest="command", required=True)
    p_validate = sub.add_parser("validate", help="validate a run directory/JSON")
    p_validate.add_argument("path")
    p_truth = sub.add_parser("truth", help="truth-based recall/precision")
    p_truth.add_argument("result")
    p_truth.add_argument("truth")
    p_truth.add_argument("--negatives",
                         help="JSON positive list or object with 'negatives'")
    args = parser.parse_args(argv)
    if args.command == "validate":
        report = validate_path(args.path)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report.get("ok") else 1
    result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
    negatives = None
    if args.negatives:
        negatives = json.loads(Path(args.negatives).read_text(encoding="utf-8"))
        if isinstance(negatives, dict):
            negatives = (negatives.get("negatives")
                         if negatives.get("negatives") is not None
                         else negatives.get("functions"))
    metrics = evaluate_truth(result, truth, negatives=negatives)
    print(json.dumps(metrics, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

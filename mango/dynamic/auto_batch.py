"""Batch runner for the automatic AC15 truth35 closed loop."""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from mango.dynamic import auto_loop

SCHEMA = "mango-auto-batch/1"


def review_candidate(report: dict) -> bool:
    """空 dynamic_queue 的 review 函数是否是一个可动态验证的候选。

    Study 会把 wrapper 介导、静态尚未确认溢出的链保留在函数级 ``review``，
    而不是 ``keep``。动态验证正是确认这类候选的手段，但前提是有明确映射
    到该 handler 的 HTTP endpoint，且至少一条 keep/review 链的源可被请求
    控制。纯 review 函数可能没有 kept 链，但有可用的 representative chain；
    这类候选同样值得进入动态验证，而不是被静态 keep_count 永久挡在门外。
    """
    keep = report.get("keep") or {}
    if keep.get("decision") != "review":
        return False
    if not (keep.get("keep_count") or keep.get("review_count")):
        return False
    chains = (report.get("flow") or {}).get("chains") or []
    controllable = False
    for item in keep.get("chains") or []:
        if item.get("decision") not in ("keep", "review"):
            continue
        index = item.get("chain_index")
        if not isinstance(index, int) or not 0 <= index < len(chains):
            continue
        source = chains[index].get("source") or {}
        if str(source.get("kind") or "") not in ("", "configuration_unverified"):
            controllable = True
            break
    if not controllable:
        return False
    try:
        from mango.dynamic import poc_build
        endpoint = poc_build.endpoint_for(
            report.get("endpoints") or [],
            str(report.get("function") or ""),
            str(report.get("address") or ""))
    except Exception:                                       # noqa: BLE001
        return False
    mapping = endpoint.get("mapping") or {}
    return bool(endpoint.get("uri")
                and mapping.get("mapping_status") == "found")


def load_reports(reports_dir) -> list[tuple[Path, dict]]:
    """Load every study report once, in stable folder order."""
    root = Path(reports_dir)
    loaded = []
    for folder in sorted(p for p in root.iterdir()
                         if p.is_dir() and (p / "report.json").is_file()):
        try:
            report = json.loads((folder / "report.json").read_text(
                encoding="utf-8"))
        except Exception:                                   # noqa: BLE001
            continue
        loaded.append((folder, report))
    return loaded


def firmware_endpoints(loaded: list[tuple[Path, dict]]) -> list[dict]:
    """Union endpoint mappings discovered in any report of one firmware."""
    seen, result = set(), []
    for _folder, report in loaded:
        for mapping in report.get("endpoints") or []:
            if not isinstance(mapping, dict):
                continue
            key = (mapping.get("endpoint"),
                   mapping.get("handler") or mapping.get("handler_name"),
                   mapping.get("handler_address"),
                   mapping.get("mapping_status"))
            if key in seen:
                continue
            seen.add(key)
            result.append(mapping)
    return result


def helper_candidate(report: dict, endpoints: list[dict]) -> bool:
    """A helper filtered only for lacking an endpoint, reachable via its caller.

    The kept chain's source location names the calling handler.  If that caller
    has a usable firmware-wide endpoint mapping, the helper is testable through
    it even though the helper itself is not registered.
    """
    keep = report.get("keep") or {}
    if keep.get("decision") != "filtered" or not keep.get("keep_count"):
        return False
    if keep.get("filter_reason") != "not-form/from-handler-and-no-endpoint":
        return False
    if report.get("dynamic_queue"):
        return False
    try:
        from mango.dynamic import poc_build
        direct = poc_build.endpoint_for(
            report.get("endpoints") or [],
            str(report.get("function") or ""),
            str(report.get("address") or ""))
    except Exception:                                       # noqa: BLE001
        direct = {}
    if (direct.get("mapping") or {}).get("mapping_status") == "found":
        return False
    chains = (report.get("flow") or {}).get("chains") or []
    for item in keep.get("chains") or []:
        if item.get("decision") != "keep":
            continue
        index = item.get("chain_index")
        if not isinstance(index, int) or not 0 <= index < len(chains):
            continue
        chain = chains[index]
        source = chain.get("source") or {}
        if str(source.get("kind") or "") in ("", "configuration_unverified"):
            continue
        if poc_build.caller_endpoint_for(endpoints or [], chain):
            return True
    return False


def _truth_metrics(records: list[dict], truth_path) -> dict:
    truth = json.loads(Path(truth_path).read_text(encoding="utf-8"))
    names = {str(name).lower() for name in (truth.get("functions") or {})}
    by_name = {str(r.get("function") or "").lower(): r for r in records}
    tested = {name for name in names if by_name.get(name, {}).get("status")
              in ("positive", "no_positive")}
    positive = {name for name in tested
                if by_name[name].get("status") == "positive"}
    skipped = {name for name in names
               if by_name.get(name, {}).get("status") == "skipped_no_queue"}
    return {
        "truth_total": len(names),
        "truth_tested": len(tested),
        "truth_in_records": len([n for n in names if n in by_name]),
        "truth_skipped_no_queue": sorted(skipped),
        "truth_positive_functions": sorted(positive),
        "truth_untested": sorted(names - tested),
        "recall_on_tested_truth": round(len(positive) / len(tested), 4) if tested else None,
        "observed_hit_fraction_all_truth": round(len(positive) / len(names), 4) if names else None,
    }


def run_batch(reports_dir, *, rootfs: str, truth_path=None, out_path=None,
              run_dynamic: bool = True, limit: int | None = None,
              only: str | None = None, auto_endpoint: bool = False,
              binary: str | None = None, resume: bool = False,
              knowledge_path: str | None = None,
              log=print) -> dict:
    reports_dir = Path(reports_dir)
    loaded = load_reports(reports_dir)
    all_endpoints = firmware_endpoints(loaded)
    records: list[dict] = []
    summary = {
        "schema": SCHEMA,
        "reports_dir": str(reports_dir),
        "rootfs": str(rootfs),
        "run_dynamic": bool(run_dynamic),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "finished_at": None,
        "elapsed_s": None,
        "records": records,
    }
    target = Path(out_path) if out_path else (reports_dir / "auto-batch-summary.json")

    def truth_block():
        if not truth_path:
            return
        try:
            summary["truth"] = _truth_metrics(records, truth_path)
            summary.pop("truth_error", None)
        except Exception as exc:                          # noqa: BLE001
            summary["truth_error"] = f"{type(exc).__name__}: {exc}"

    def checkpoint():
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(target)

    started = time.monotonic()
    for folder, report in loaded:
        function = str(report.get("function") or folder.name)
        if only and only.lower() not in function.lower():
            continue
        if limit is not None and len(records) >= limit:
            break
        queue = report.get("dynamic_queue") or []
        run_review = False
        run_helper = False
        if not queue and review_candidate(report):
            try:
                from mango.rules import function_keep
                queue = function_keep.dynamic_queue(
                    [report.get("keep") or {}],
                    (report.get("flow") or {}).get("chains") or [], 2,
                    include_review=True)
            except Exception:                               # noqa: BLE001
                queue = []
            run_review = bool(queue)
            if run_review:
                log(f"[auto-batch] {function}: review candidate with mapped "
                    f"endpoint; testing {len(queue)} kept chains")
        if not queue and helper_candidate(report, all_endpoints):
            try:
                from mango.rules import function_keep
                queue = function_keep.dynamic_queue(
                    [report.get("keep") or {}],
                    (report.get("flow") or {}).get("chains") or [], 2,
                    include_filtered=True)
            except Exception:                               # noqa: BLE001
                queue = []
            run_helper = bool(queue)
            if run_helper:
                log(f"[auto-batch] {function}: helper via caller endpoint; "
                    f"testing {len(queue)} kept chains")
        if not queue:
            records.append({"folder": folder.name, "function": function,
                            "status": "skipped_no_queue"})
            log(f"[auto-batch] {function}: skipped (empty dynamic_queue)")
            checkpoint()
            continue
        auto_path = folder / "auto-loop.json"
        if resume and auto_path.is_file():
            try:
                prior = json.loads(auto_path.read_text(encoding="utf-8"))
            except Exception:                              # noqa: BLE001
                prior = {}
            if prior.get("status") in ("positive", "no_positive"):
                records.append({
                    "folder": folder.name, "function": function,
                    "status": prior.get("status"), "elapsed_s": None,
                    "dynamic_verdicts": prior.get("dynamic_verdicts"),
                    "positive_chains": prior.get("positive_chains"),
                    "dynamic_ran": prior.get("dynamic_ran"),
                    "profile": (prior.get("environment") or {}).get("profile"),
                    "queue_chains": len(queue), "resumed": True})
                log(f"[auto-batch] {function}: resumed {prior.get('status')}")
                checkpoint()
                continue
        t0 = time.monotonic()
        log(f"[auto-batch] {function}: run ({len(queue)} queued chains)")
        try:
            dynamic_kwargs = {"binary": binary} if binary else {}
            if run_review:
                dynamic_kwargs["review_queue"] = True
            if run_helper:
                dynamic_kwargs["caller_queue"] = True
                dynamic_kwargs["firmware_endpoints"] = all_endpoints
            result = auto_loop.run_for_folder(
                folder, rootfs=rootfs, run_dynamic=run_dynamic, log=log,
                auto_endpoint=auto_endpoint,
                dynamic_kwargs=dynamic_kwargs,
                knowledge_path=knowledge_path)
            rec = {"folder": folder.name, "function": function,
                   "status": result.get("status"),
                   "elapsed_s": round(time.monotonic() - t0, 1),
                   "dynamic_verdicts": result.get("dynamic_verdicts"),
                   "positive_chains": result.get("positive_chains"),
                   "dynamic_ran": result.get("dynamic_ran"),
                   "profile": (result.get("environment") or {}).get("profile")}
        except Exception as exc:                           # noqa: BLE001
            rec = {"folder": folder.name, "function": function,
                   "status": "error",
                   "elapsed_s": round(time.monotonic() - t0, 1),
                   "error": f"{type(exc).__name__}: {exc}"}
            log(f"[auto-batch] {function}: ERROR {rec['error']}")
        rec["queue_chains"] = len(queue)
        if run_review:
            rec["queue_source"] = "review-candidate"
        if run_helper:
            rec["queue_source"] = "caller-endpoint-helper"
        records.append(rec)
        checkpoint()

    truth_block()
    summary["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    summary["elapsed_s"] = round(time.monotonic() - started, 1)
    checkpoint()
    return summary


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Mango AC15 truth auto-batch loop")
    p.add_argument("reports_dir")
    p.add_argument("--rootfs", required=True)
    p.add_argument("--truth")
    p.add_argument("--out")
    p.add_argument("--limit", type=int)
    p.add_argument("--only")
    p.add_argument("--no-run-dynamic", action="store_true")
    p.add_argument("--auto-endpoint", action="store_true")
    p.add_argument("--binary")
    p.add_argument("--mutation-knowledge")
    p.add_argument("--resume", action="store_true",
                   help="reuse existing auto-loop.json for positive/no_positive folders")
    args = p.parse_args(argv)
    summary = run_batch(
        args.reports_dir, rootfs=args.rootfs, truth_path=args.truth,
        out_path=args.out, run_dynamic=not args.no_run_dynamic,
        limit=args.limit, only=args.only, auto_endpoint=args.auto_endpoint,
        binary=args.binary, resume=args.resume,
        knowledge_path=args.mutation_knowledge)
    print(json.dumps({"records": len(summary["records"]),
                      "truth": summary.get("truth"),
                      "elapsed_s": summary.get("elapsed_s")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

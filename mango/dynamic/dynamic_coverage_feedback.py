"""Bounded coverage-feedback length extension for no-crash dynamic chains.

Start from the longest BOF source request already tried, collect QEMU exec
coverage, then grow the payload (length doubling) only while it adds new guest
basic-block PCs.  This is a minimal coverage-guide loop, not full mutation
fuzzing.  Results go to ``coverage-feedback.json`` and do not change the
original ``dynamic.json`` verdict.
"""
from __future__ import annotations

import copy
import json
import time
import urllib.parse
from pathlib import Path

from mango.dynamic import dynamic_coverage
from mango.dynamic import dynamic_rules
from mango.dynamic import path_priority
from mango.dynamic import mutation_knowledge
from mango.dynamic import request_fuzzer
from mango.dynamic.request_oracle import schema_hints, typed_variants

SCHEMA = "mango-coverage-feedback/1"


def with_value(request: dict, value: str) -> dict:
    """Return a copy of a form request whose source field gets ``value``."""
    req = copy.deepcopy(request)
    param = str(req.get("param") or "")
    if not param:
        raise ValueError("request 没有 param")
    pairs = urllib.parse.parse_qsl(str(req.get("body") or ""), keep_blank_values=True)
    if not pairs:
        pairs = [(param, "")]
    replaced = False
    out_pairs = []
    for key, old in pairs:
        if key == param and not replaced:
            out_pairs.append((key, value))
            replaced = True
        elif key == param:
            # keep only one value for the fuzzed field, preserve other fields
            continue
        else:
            out_pairs.append((key, old))
    if not replaced:
        out_pairs.append((param, value))
    body = urllib.parse.urlencode(out_pairs)
    req["body"] = body
    req["value"] = value
    headers = dict(req.get("headers") or {})
    headers["Content-Length"] = str(len(body))
    if not str(headers.get("Content-Type") or "").lower().startswith(
            "application/x-www-form-urlencoded"):
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req["headers"] = headers
    return req


def _row_status(result: dict) -> str:
    if dynamic_rules.is_crash_code(result.get("exit")):
        return "crash"
    return "ok" if result.get("ok") else "error"


def input_dependency_signal(chain: dict) -> dict:
    """Coverage delta after changing the source value = input-sensitive path.

    This is a differential-coverage proxy, not a taint proof.  The base
    coverage step is excluded because all of its PCs are "new" by definition.
    """
    steps = list(chain.get("steps") or [])[1:]
    items = steps + list(chain.get("field_mutations") or []) \
        + list(chain.get("schema_mutations") or []) \
        + list((chain.get("firmagent") or {}).get("attempts") or [])
    new_pcs = [int(item.get("new_pcs") or 0) for item in items
               if item.get("status") != "error"]
    new_edges = [int(item.get("new_edges") or 0) for item in items
                 if item.get("status") != "error"]
    total = sum(new_pcs)
    total_edges = sum(new_edges)
    return {
        "input_dependent": total > 0 or total_edges > 0,
        "new_pcs_observed": total,
        "max_new_pcs": max(new_pcs) if new_pcs else 0,
        "new_edges_observed": total_edges,
        "max_new_edges": max(new_edges) if new_edges else 0,
        "method": "differential-coverage-proxy",
        "limitation": "coverage delta suggests input-sensitive code; not taint proof",
    }


def _variant_text(variant: dict) -> str:
    value = variant.get("value")
    if variant.get("type") == "string":
        return str(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _positive_from_guard_probe(folder: Path) -> set[int]:
    path = folder / "guard-probe.json"
    if not path.is_file():
        return set()
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:                                    # noqa: BLE001
        return set()
    return {int(chain["chain_index"]) for chain in doc.get("chains") or []
            if chain.get("positive") and chain.get("chain_index") is not None}


def run_for_folder(folder, *, only: str | None = None, max_length: int = 16384,
                   max_rounds: int = 8, dfilter: str | None = None,
                   verdicts=("dynamic_no_crash", "dynamic_unverified"),
                   write: bool = True, include_known_positive: bool = False,
                   sink_categories=("bof",), prioritize: bool = False,
                   firmagent_candidates: int = 0,
                   firmagent_generations: int = 2,
                   firmagent_max_corpus: int = 8,
                   firmagent_guard_field_limit: int = 8,
                   knowledge=None,
                   log=print) -> dict:
    folder = Path(folder)
    dynamic = json.loads((folder / "dynamic.json").read_text(encoding="utf-8"))
    m = dynamic.get("measurements") or {}
    arch = str(m.get("arch") or "armel")
    rootfs = str(m.get("rootfs") or "")
    binary = str(m.get("binary") or "")
    host = str(m.get("host") or "127.0.0.1")
    port = int(m.get("port") or 80)
    bootstrap_path = m.get("bootstrap_path")
    pre_requests = m.get("pre_requests") or None
    timeout = float(m.get("timeout") or 8.0)
    if not rootfs or not binary:
        raise ValueError("coverage feedback 需要 dynamic.json 的 rootfs/binary")
    skip_positive = (set() if include_known_positive
                     else _positive_from_guard_probe(folder))
    document = {"schema": SCHEMA, "function": dynamic.get("function") or
                ((dynamic.get("results") or [{}])[0].get("function")),
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "dfilter": dfilter, "max_length": max_length, "chains": []}
    report = {}
    report_path = folder / "report.json"
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception:                                  # noqa: BLE001
            report = {}
    priorities = {}
    try:
        priorities = {p["chain_index"]: p for p in path_priority.chain_priorities(report)}
    except Exception:                                      # noqa: BLE001
        priorities = {}
    results = list(dynamic.get("results") or [])
    if prioritize and priorities:
        results.sort(key=lambda r: (-float(
            (priorities.get(r.get("chain_index")) or {}).get("score") or 0),
            r.get("chain_index") or 0))
    for result in results:
        if result.get("verdict") not in set(verdicts or ()):
            continue
        index = int(result.get("chain_index") or 0)
        if index in skip_positive:
            continue
        if only and only.lower() not in str(result.get("function") or "").lower():
            continue
        if (sink_categories is not None
                and str(result.get("sink_category") or "").lower()
                not in {str(c).lower() for c in sink_categories}):
            continue
        rows = result.get("rows") or []
        seed = max((r for r in rows if isinstance(r.get("req"), dict) and r["req"].get("param")),
                   key=lambda r: len(str(r["req"].get("value") or "")), default=None)
        if not seed:
            continue
        request = seed["req"]
        value = str(request.get("value") or "")
        doc = {"chain_index": index, "function": result.get("function"),
               "original_verdict": result.get("verdict"), "source_param": result.get("source_param"),
               "base_length": len(value), "steps": [], "positive": False}
        signature = mutation_knowledge.mutation_signature(result)
        doc["failure_signature"] = signature
        doc["strategy_order"] = mutation_knowledge.strategy_order(
            signature, knowledge)
        if index in priorities:
            doc["priority"] = priorities[index]
        log(f"    coverage-feedback {result.get('function')} chain {index}: "
            f"base {len(value)}B")
        seen: set[int] = set()
        seen_edges: set[tuple[int, int]] = set()
        current_len = len(value)
        try:
            base = dynamic_coverage.collect_for_request(
                request, arch=arch, rootfs=rootfs, binary=binary, host=host,
                port=port, bootstrap_path=bootstrap_path, timeout=timeout,
                dfilter=dfilter, pre_requests=pre_requests)
        except Exception as exc:                              # noqa: BLE001
            doc["error"] = repr(exc)
            document["chains"].append(doc)
            continue
        base_edges = set(base.get("edges") or [])
        doc["steps"].append({"length": current_len, "pcs": len(base.get("pcs") or []),
                             "new_pcs": len(base.get("pcs") or []),
                             "edges": len(base_edges),
                             "new_edges": len(base_edges),
                             "status": _row_status(base), "bytes": base.get("bytes")})
        seen |= set(base.get("pcs") or [])
        seen_edges |= base_edges
        if _row_status(base) == "crash":
            doc["positive"] = True
            document["chains"].append(doc)
            continue
        if not base.get("ok"):
            doc["error"] = base.get("error") or "base coverage collection failed"
            document["chains"].append(doc)
            continue
        report_path = folder / "report.json"
        report = {}
        if report_path.is_file():
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except Exception:                                  # noqa: BLE001
                report = {}

        def _try_field_stage():
            nonlocal seen, seen_edges
            if not report:
                return
            param = str(request.get("param") or "")
            try:
                from mango.dynamic.dynamic_poc_assist import build_candidate_request
                from mango.dynamic.guard_fields import field_candidates
                guard_variants = field_candidates(
                    report, value, source_param=param or None,
                    max_candidates=8)
            except Exception:                                  # noqa: BLE001
                guard_variants = []
            mutations = []
            for fields in guard_variants:
                if not isinstance(fields, dict):
                    continue
                if not any(k != param for k in fields):
                    continue
                try:
                    candidate = build_candidate_request(
                        request, {"param": param, "value": value,
                                  "fields": fields})
                    got = dynamic_coverage.collect_for_request(
                        candidate, arch=arch, rootfs=rootfs, binary=binary,
                        host=host, port=port, bootstrap_path=bootstrap_path,
                        timeout=timeout, dfilter=dfilter,
                        pre_requests=pre_requests)
                except Exception as exc:                       # noqa: BLE001
                    mutations.append({"fields": fields, "error": repr(exc)})
                    continue
                pcs = set(got.get("pcs") or [])
                new_pcs = pcs - seen
                edges = set(got.get("edges") or [])
                new_edges = edges - seen_edges
                status = _row_status(got)
                mutations.append({
                    "fields": fields, "pcs": len(pcs), "new_pcs": len(new_pcs),
                    "edges": len(edges), "new_edges": len(new_edges),
                    "status": status, "bytes": got.get("bytes")})
                log(f"      field guard {sorted(fields)[:5]} -> pcs={len(pcs)} "
                    f"new={len(new_pcs)} status={status}")
                if status == "crash":
                    doc["positive"] = True
                    break
                seen |= pcs
                seen_edges |= edges
            if mutations:
                doc["field_mutations"] = mutations

        def _try_schema_stage():
            nonlocal seen, seen_edges
            hint = None
            for row in rows:
                outcome = row.get("result") or {}
                hint = schema_hints(outcome.get("resp") or "")
                if hint:
                    break
            if not hint:
                return
            doc["schema_hint"] = hint
            mutations = []
            for variant in typed_variants(value):
                candidate = with_value(request, _variant_text(variant))
                try:
                    got = dynamic_coverage.collect_for_request(
                        candidate, arch=arch, rootfs=rootfs, binary=binary,
                        host=host, port=port, bootstrap_path=bootstrap_path,
                        timeout=timeout, dfilter=dfilter,
                        pre_requests=pre_requests)
                except Exception as exc:                      # noqa: BLE001
                    mutations.append({"type": variant.get("type"),
                                      "error": repr(exc)})
                    continue
                pcs = set(got.get("pcs") or [])
                new_pcs = pcs - seen
                edges = set(got.get("edges") or [])
                new_edges = edges - seen_edges
                status = _row_status(got)
                mutations.append({
                    "type": variant.get("type"), "value": _variant_text(variant)[:80],
                    "pcs": len(pcs), "new_pcs": len(new_pcs),
                    "edges": len(edges), "new_edges": len(new_edges),
                    "status": status, "bytes": got.get("bytes")})
                log(f"      schema {variant.get('type')} -> pcs={len(pcs)} "
                    f"new={len(new_pcs)} status={status}")
                if status == "crash":
                    doc["positive"] = True
                    break
                seen |= pcs
                seen_edges |= edges
            doc["schema_mutations"] = mutations

        def _try_length_stage():
            nonlocal seen, seen_edges, current_len
            for _ in range(max(0, int(max_rounds))):
                next_len = min(int(max_length), current_len * 2)
                if next_len <= current_len:
                    break
                candidate = with_value(request, "A" * next_len)
                try:
                    got = dynamic_coverage.collect_for_request(
                        candidate, arch=arch, rootfs=rootfs, binary=binary,
                        host=host, port=port, bootstrap_path=bootstrap_path,
                        timeout=timeout, dfilter=dfilter,
                        pre_requests=pre_requests)
                except Exception as exc:                          # noqa: BLE001
                    doc["error"] = repr(exc)
                    break
                pcs = set(got.get("pcs") or [])
                new_pcs = pcs - seen
                edges = set(got.get("edges") or [])
                new_edges = edges - seen_edges
                status = _row_status(got)
                doc["steps"].append({"length": next_len, "pcs": len(pcs),
                                     "new_pcs": len(new_pcs), "status": status,
                                     "edges": len(edges),
                                     "new_edges": len(new_edges),
                                     "bytes": got.get("bytes")})
                log(f"      {next_len}B -> pcs={len(pcs)} new={len(new_pcs)} status={status}")
                if status == "crash":
                    doc["positive"] = True
                    break
                if not got.get("ok") or not (new_pcs or new_edges):
                    break
                seen |= pcs
                seen_edges |= edges
                current_len = next_len

        for strategy in doc["strategy_order"]:
            if doc.get("positive"):
                break
            if strategy == "field_guard":
                _try_field_stage()
            elif strategy == "schema":
                _try_schema_stage()
            elif strategy == "length":
                _try_length_stage()
        if firmagent_candidates > 0 and not doc.get("positive"):
            tried = {value}
            tried.update(
                "A" * int(step.get("length") or 0)
                for step in doc.get("steps") or []
                if step.get("length"))
            tried.update(
                str(item.get("value"))
                for item in doc.get("schema_mutations") or []
                if item.get("value") is not None)
            try:
                fuzz = request_fuzzer.fuzz_request(
                    request, arch=arch, rootfs=rootfs, binary=binary,
                    host=host, port=port, bootstrap_path=bootstrap_path,
                    timeout=timeout, dfilter=dfilter,
                    pre_requests=pre_requests,
                    max_candidates=int(firmagent_candidates),
                    max_generations=int(firmagent_generations),
                    max_corpus=int(firmagent_max_corpus),
                    initial_seen=seen, initial_edges=seen_edges,
                    tried_values=tried,
                    report=report,
                    guard_field_limit=int(firmagent_guard_field_limit), log=log)
                doc["firmagent"] = fuzz
                if fuzz.get("positive"):
                    doc["positive"] = True
            except Exception as exc:                      # noqa: BLE001
                doc["firmagent_error"] = f"{type(exc).__name__}: {exc}"
        document["chains"].append(doc)
    for chain in document["chains"]:
        chain["input_dependency"] = input_dependency_signal(chain)
    document["input_dependent_chains"] = [
        c.get("chain_index") for c in document["chains"]
        if (c.get("input_dependency") or {}).get("input_dependent")]
    document["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    document["positive_chains"] = [
        {"chain_index": c.get("chain_index"), "function": c.get("function")}
        for c in document["chains"] if c.get("positive")]
    if write:
        (folder / "coverage-feedback.json").write_text(
            json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    return document


__all__ = ["SCHEMA", "with_value", "run_for_folder"]

"""Bounded guard-field completion probe for no-crash dynamic chains.

Source-only dynamic requests miss handlers that first require another field
(for AC15 ``formSetCfm``, ``funcname=save_list_data`` plus a >4-byte
``funcpara2`` before reaching the sprintf sink).  This optional pass generates
field candidates from ``guard_fields`` and executes them separately.  It keeps
its own ``guard-probe.json``; existing dynamic verdicts are not mutated.
"""
from __future__ import annotations

import copy
import json
import os
import time
import urllib.parse
from pathlib import Path

from mango.dynamic import dynamic_rules
from mango.dynamic import dynamic_runner
from mango.dynamic import guard_fields
from mango.dynamic import poc_build

SCHEMA = "mango-dynamic-guard-probe/1"


def _record(result: dict, rows: list[dict], *, dynamic: dict,
            original_verdict: str) -> dict:
    control = (dynamic.get("control") or {}).get("status", "")
    env_broken = bool(dynamic.get("env_broken"))
    probe_verdict = dynamic_rules.chain_verdict(
        rows, env_broken=env_broken, control_status=control) if rows else None
    return {
        "chain_index": result.get("chain_index"),
        "function": result.get("function"),
        "original_verdict": original_verdict,
        "probe_verdict": probe_verdict,
        "positive": probe_verdict in ("dynamic_crash", "dynamic_confirmed"),
        "field_variants": sorted({tuple(sorted((r["fields"] or {}).keys())) for r in rows}),
        "attempts": [{
            "fields": {key: (value if len(str(value)) < 100 else str(value)[:60] + f"…{len(str(value))}B")
                       for key, value in (row["fields"] or {}).items()},
            "payload_len": row["payload_len"],
            "status": (row["result"] or {}).get("status"),
            "signal": (row["result"] or {}).get("signal", ""),
            "exit": (row["result"] or {}).get("exit"),
            "resp_len": (row["result"] or {}).get("resp_len"),
        } for row in rows],
    }


def run_for_folder(folder, *, binary=None, rootfs=None, arch=None, host=None,
                   port=None, bootstrap_path=None, timeout=None,
                   verdicts=("dynamic_no_crash", "dynamic_unverified"),
                   max_payloads: int = 6, max_field_variants: int = 16,
                   max_attempts: int = 40, only: str | None = None,
                   write: bool = True, log=print) -> dict:
    """Try guard-derived form fields on selected no-crash chains.

    Each attempt uses the existing dynamic measurement/runtime arguments and
    records the actual isolated request result.  No static or dynamic verdict
    is overwritten; a positive candidate is a separate supplemental record.
    """
    folder = Path(folder)
    dynamic = json.loads((folder / "dynamic.json").read_text(encoding="utf-8"))
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    pseudocode = ""
    state_path = folder / "state.json"
    if state_path.is_file():
        try:
            pseudocode = guard_fields.pseudocode_from_state(
                state_path, str(report.get("function") or ""),
                str(report.get("address") or ""))
        except Exception:  # noqa: BLE001
            pseudocode = ""
    m = dynamic.get("measurements") or {}
    binary = str(binary or m.get("binary") or "")
    rootfs = str(rootfs or m.get("rootfs") or "")
    arch = str(arch or m.get("arch") or "")
    host = str(host or m.get("host") or "127.0.0.1")
    port = int(port or m.get("port") or 80)
    bootstrap_path = (bootstrap_path if bootstrap_path is not None
                      else m.get("bootstrap_path"))
    timeout = float(timeout or m.get("timeout") or 8.0)
    if not binary or not rootfs:
        raise ValueError("guard probe 需要 dynamic.json 中的 binary/rootfs")
    runtime = dynamic_runner.find_runtime(arch, rootfs, binary)
    if not runtime:
        raise ValueError("找不到可执行运行时（需要 Linux+qemu 和 rootfs）")
    check = m.get("check") or ""
    effect_path = dynamic_runner._effect_path(rootfs, check) if check else ""
    wanted = set(verdicts or ())
    document = {"schema": SCHEMA, "function": report.get("function"),
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "chains": [], "limitations": [
                    "候选字段/值来自静态 guard，属于 best-effort 猜测；未命中也可能是约束未覆盖。",
                    "本结果单独写 guard-probe.json，不修改 dynamic.json 的原 verdict。",
                ]}
    for result in dynamic.get("results") or []:
        if result.get("verdict") not in wanted:
            continue
        if only and only.lower() not in str(result.get("function") or "").lower():
            continue
        base = next((row.get("req") for row in result.get("rows") or []
                     if isinstance(row.get("req"), dict)
                     and str(row["req"].get("channel") or "form").lower() == "form"),
                    None)
        if not base:
            document["chains"].append({
                "chain_index": result.get("chain_index"), "function": result.get("function"),
                "original_verdict": result.get("verdict"), "positive": False,
                "skipped": "no form-channel seed request"})
            continue
        source = str(result.get("source_param") or base.get("param") or "")
        category = str(result.get("sink_category") or "").lower()
        payloads = poc_build.payloads(category)[:max(1, int(max_payloads))]
        candidates = []
        for payload in payloads:
            for fields in guard_fields.field_candidates(
                    report, payload, source_param=source,
                    max_candidates=max_field_variants,
                    pseudocode=pseudocode or None):
                if set(fields) == {source}:
                    continue
                candidates.append((payload, fields))
        rows = []
        attempts = 0
        log(f"    guard-probe {result.get('function')} chain {result.get('chain_index')}: "
            f"{len(candidates)} field candidates")
        for payload, fields in candidates:
            if attempts >= max_attempts:
                break
            request = copy.deepcopy(base)
            body = urllib.parse.urlencode(fields)
            request["body"] = body
            request["method"] = "POST"
            request["param"] = source
            request["value"] = payload
            request.setdefault("headers", {})["Content-Type"] = "application/x-www-form-urlencoded"
            request["headers"]["Content-Length"] = str(len(body))
            if effect_path:
                try:
                    os.remove(effect_path)
                except OSError:
                    pass
            outcome = dynamic_runner.run_isolated_request(
                request, runtime, timeout=timeout, host=host,
                bootstrap_path=bootstrap_path)
            if effect_path and os.path.exists(effect_path):
                outcome = dict(outcome)
                outcome["status"] = "exec-confirmed"
            rows.append({"fields": fields, "payload_len": len(payload),
                         "result": outcome})
            attempts += 1
            if outcome.get("status") in ("crash", "exec-confirmed"):
                log(f"    guard-probe POSITIVE chain {result.get('chain_index')} "
                    f"{len(payload)}B {outcome.get('status')}")
                break
        document["chains"].append(_record(result, rows, dynamic=dynamic,
                                          original_verdict=result.get("verdict")))
    document["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    if write:
        (folder / "guard-probe.json").write_text(
            json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    return document


__all__ = ["SCHEMA", "run_for_folder"]

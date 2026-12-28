"""Find hidden HTTP endpoints for a dynamic queue chain, confirmed by gdb.

FirmAgent relies on a handler/parameter dictionary plus dynamic feedback to
reach hidden source points.  This is the small, reproducible Mango slice of
that idea: generate candidates from an existing endpoint pool plus name-based
variants, send each candidate, and accept a path only when the target handler
breakpoint is actually hit.  A route that merely returns HTTP 200 is not
accepted (the wrong-path ``formSetCfm`` pilot proved why).

Confirmation only says the URL dispatches to the handler.  It is not proof of
a vulnerability and does not change dynamic chain verdicts by itself.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMA = "mango-endpoint-discovery/1"

NAME_STOPWORDS = {"form", "from", "get", "set", "the"}
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|\d+")


def _words(value: str) -> list[str]:
    return [part.lower() for part in _CAMEL.findall(str(value or ""))]


def _normal_path(value) -> str:
    text = str(value or "").strip().strip("\"'")
    if not text or text.startswith("/") or any(ch.isspace() for ch in text):
        if text.startswith("/") and not any(ch.isspace() for ch in text):
            return text.split("?", 1)[0].split("#", 1)[0]
        return ""
    return "/" + text.split("?", 1)[0].split("#", 1)[0]


def candidate_paths(function: str, endpoints=(), *, limit: int = 12) -> list[str]:
    """Rank endpoint candidates from a dictionary, then add name variants.

    ``endpoints`` accepts plain paths or ``{"endpoint": path}`` dicts (the
    output shape of ``page_endpoint_analysis.scan``).  Candidate confirmation
    still needs the VM/gdb step; this is only an ordered shortlist.
    """
    if limit < 1:
        return []
    tokens = set(_words(function)) - NAME_STOPWORDS
    pool: list[str] = []
    for item in endpoints:
        raw = item.get("endpoint") if isinstance(item, dict) else item
        path = _normal_path(raw)
        if path and path not in pool:
            pool.append(path)
    scored = []
    for index, path in enumerate(pool):
        low = path.lower()
        score = sum(1 for token in tokens if token in low)
        if score:
            scored.append((-score, index, path))
    scored.sort()
    ranked = [path for _, _, path in scored]

    original = str(function or "")
    base = original
    if base.lower().startswith("form"):
        base = base[4:]
    elif base.lower().startswith("from"):
        base = base[4:]
    variants: list[str] = []
    if base:
        first_lower = base[:1].lower() + base[1:]
        for name in (base, first_lower, base.lower()):
            path = _normal_path("/goform/" + name)
            if path and path not in variants:
                variants.append(path)
    original_variants: list[str] = []
    if original and original != base:
        first_lower = original[:1].lower() + original[1:]
        for name in (original, first_lower, original.lower()):
            path = _normal_path("/goform/" + name)
            if path and path not in variants and path not in original_variants:
                original_variants.append(path)
    out: list[str] = []
    for path in variants + original_variants + ranked:
        if path not in out:
            out.append(path)
    return out[:limit]


def _first_queue(report: dict) -> tuple[dict, dict]:
    chains = (report.get("flow") or {}).get("chains") or []
    for item in report.get("dynamic_queue") or []:
        index = item.get("chain_index")
        if not isinstance(index, int) or not 0 <= index < len(chains):
            continue
        chain = chains[index]
        if str((chain.get("source") or {}).get("kind") or "") == "configuration_unverified":
            continue
        return item, chain
    raise ValueError("report 没有可探测的外部输入动态队列")


def _apply(folder: Path, result: dict, path: str) -> None:
    report_path = folder / "report.json"
    report = json.loads(report_path.read_text(encoding="utf-8-sig"))
    endpoints = [item for item in report.get("endpoints") or []
                 if isinstance(item, dict) and item.get("endpoint") != path]
    endpoints.append({
        "endpoint": path,
        "handler_address": report.get("address"),
        "handler_name": report.get("function"),
        "mapping_status": "found",
        "confidence": "high",
        "method": "gdb-handler-probe",
        "source": "mango endpoint-discovery",
        "evidence": {"handler_reached": True,
                     "candidate_hits": next(c.get("hits") for c in result["candidates"]
                                            if c["path"] == path)},
    })
    report["endpoints"] = endpoints
    report["endpoint_discovery"] = {
        "schema": SCHEMA, "path": path, "method": "gdb-handler-probe", "confirmed": True}
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                           encoding="utf-8")


def discover_for_folder(folder, candidates, *, binary=None, rootfs=None, arch=None,
                        host=None, port=None, bootstrap_path=None,
                        timeout: float = 4.0, ready_timeout: float = 10.0,
                        write: bool = False, apply: bool = False,
                        stop_on_first: bool = False, log=print) -> dict:
    """Probe candidate paths for one Study until the target handler is hit.

    The caller must be in a Linux qemu-user environment with the target
    rootfs.  A confirmed path is returned in ``confirmed``; only ``apply=True``
    writes it into ``report.json`` (and only ``write=True`` writes the
    ``endpoint-discovery.json`` sidecar).
    """
    folder = Path(folder)
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    item, chain = _first_queue(report)
    dynamic = json.loads((folder / "dynamic.json").read_text(encoding="utf-8")) \
        if (folder / "dynamic.json").is_file() else {}
    measurements = dynamic.get("measurements") or {}
    binary = str(binary or measurements.get("binary") or report.get("binary") or "")
    rootfs = str(rootfs or measurements.get("rootfs") or "")
    arch = str(arch or measurements.get("arch") or report.get("arch") or "")
    host = str(host or measurements.get("host") or "127.0.0.1")
    port = int(port or measurements.get("port") or 80)
    bootstrap_path = (bootstrap_path if bootstrap_path is not None
                      else measurements.get("bootstrap_path"))
    if not binary or not rootfs:
        raise ValueError("endpoint discovery 需要 binary 和 rootfs")
    from mango.dynamic import dynamic_bof_offset as offset_probe
    from mango.dynamic import dynamic_reachability as reach
    from mango.dynamic import dynamic_runner
    from mango.dynamic import poc_build

    runtime, reason = offset_probe.prepare_runtime(arch, rootfs, binary)
    gdb_exe = offset_probe.find_gdb()
    if not runtime or not gdb_exe:
        raise ValueError(reason or "无法准备 gdb/qemu runtime 或找不到 gdb-multiarch")
    base_runtime = dynamic_runner.find_runtime(arch, rootfs, binary)
    startup_args = (base_runtime or {}).get("args") or []
    function = str(report.get("function") or item.get("function") or "")
    queue = item
    points = reach.breakpoints_for(report, queue)
    adapted = poc_build.adapt_chain(chain, function, queue.get("address") or report.get("address"))
    results = []
    for raw in candidates:
        path = _normal_path(raw)
        if not path or path in {r["path"] for r in results}:
            continue
        requests = poc_build.build_requests(adapted, {"uri": path}, port=port,
                                             host=host,
                                             cmd=measurements.get("cmd") if
                                             poc_build.is_command_category(
                                                 adapted.get("sink_category")) else None)
        if not requests:
            continue
        request = requests[0]
        log(f"      endpoint 候选 {path} …")
        probe = reach.probe_request(
            request, runtime, gdb_exe=gdb_exe, arch=arch, host=host, port=port,
            bootstrap_path=bootstrap_path, points=points, timeout=timeout,
            ready_timeout=ready_timeout, startup_args=startup_args)
        record = {
            "path": path,
            "method": request.get("method"),
            "param": request.get("param"),
            "value_len": len(request.get("value") or ""),
            "probe_ok": bool(probe.get("ok")),
            "service_ready": probe.get("service_ready"),
            "sent": probe.get("sent"),
            "hits": probe.get("hits") or {},
            "reached": probe.get("reached") or {},
            "error": probe.get("error") or "",
        }
        results.append(record)
        log(f"      endpoint {path}: handler={record['reached'].get('handler')} "
            f"hits={record['hits']}")
        if stop_on_first and (record.get("reached") or {}).get("handler"):
            break
    confirmed = [r["path"] for r in results if (r["reached"] or {}).get("handler")]
    document = {
        "schema": SCHEMA,
        "function": function,
        "folder": folder.name,
        "chain_index": queue.get("chain_index"),
        "source_param": queue.get("source_param"),
        "breakpoints": {k: f"0x{v:x}" for k, v in points.items()},
        "candidates": results,
        "confirmed": confirmed,
        "limitations": [
            "handler 命中只确认 URL 派发到目标 handler；不证明污点到达 sink 或漏洞成立。",
            "不改变 dynamic.json 的链级 verdict。",
        ],
    }
    if write:
        (folder / "endpoint-discovery.json").write_text(
            json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    for path in confirmed[:1]:
        if apply:
            _apply(folder, document, path)
    return document


def endpoint_pool(rootfs, extra=()):
    """Collect endpoint candidates from pages/JS plus caller-supplied paths."""
    from mango.analysis import page_endpoint_analysis
    paths: list[str] = []
    for item in page_endpoint_analysis.scan(rootfs):
        path = _normal_path(item.get("endpoint"))
        if path and path not in paths:
            paths.append(path)
    for item in extra:
        path = _normal_path(item)
        if path and path not in paths:
            paths.append(path)
    return paths


__all__ = ["SCHEMA", "candidate_paths", "discover_for_folder", "endpoint_pool"]

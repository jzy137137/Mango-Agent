#!/usr/bin/env python3
"""Agent plugin adapter for Mango's dynamic tools."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def _resolve(value):
    if value in (None, ""):
        return None
    path = Path(str(value)).expanduser()
    if not path.is_absolute():
        path = ROOT / path
    return str(path)


def _parent(value):
    if value in (None, ""):
        return None
    return Path(_resolve(value))


def _common(args, keys):
    out = {}
    for key in keys:
        if key not in args or args[key] is None:
            continue
        value = args[key]
        if key in {"binary", "rootfs", "pack"}:
            value = _resolve(value)
        elif key == "timeout":
            value = float(value)
        out["bootstrap_path" if key == "bootstrap" else key] = value
    return out


def validate_tool(args):
    from mango.dynamic import dynamic_runner

    folder = Path(_resolve(args["run_dir"]))
    if not (folder / "report.json").is_file():
        raise ValueError(f"not a Study directory (missing report.json): {folder}")
    options = _common(
        args, ["binary", "rootfs", "host", "port", "bootstrap", "only", "cmd",
               "check", "one_shot", "max_payloads", "timeout", "allow_stale"])
    options["retry_on_error"] = not bool(args.get("no_retry", False))
    result = dynamic_runner.run_for_folder(folder, {}, **options)
    return {
        "runtime": result["measurements"]["runtime"],
        "counts": result["counts"],
        "verdicts": result["verdicts"],
        "positive": result["positive"],
        "control": (result.get("control") or {}).get("status"),
        "env_broken": result.get("env_broken", False),
        "report_json": str(folder / "dynamic.json"),
        "report_md": str(folder / "dynamic.md"),
    }


def routes_tool(args):
    from mango.dynamic import dynamic_routes

    folder = Path(_resolve(args["run_dir"]))
    report = {}
    if (folder / "report.json").is_file():
        report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    binary = _resolve(args.get("binary")) or report.get("binary")
    if not binary or not Path(binary).is_file():
        raise ValueError("route probing needs a readable binary (argument or report.binary)")
    paths = list(args.get("paths") or [])
    paths.extend(dynamic_routes.paths_from_report(report))
    if not paths:
        raise ValueError("no candidate paths (report has no endpoint mapping; pass paths)")
    options = _common(args, ["rootfs", "host", "port", "bootstrap", "positive_path",
                             "timeout", "method"])
    return dynamic_routes.probe_target(paths, binary, **options)


def bof_tool(args):
    from mango.dynamic import dynamic_bof

    folder = Path(_resolve(args["run_dir"]))
    if args.get("offset"):
        from mango.dynamic import dynamic_bof_offset
        options = _common(args, ["binary", "rootfs", "host", "port", "bootstrap",
                                 "only", "timeout"])
        lengths = args.get("lengths")
        if isinstance(lengths, str):
            lengths = [int(item.strip()) for item in lengths.split(",") if item.strip()]
        elif lengths is not None:
            lengths = [int(item) for item in lengths]
        result = dynamic_bof_offset.run_for_folder(
            folder, lengths=lengths, **options)
        return {
            "runtime": result.get("runtime"), "gdb": result.get("gdb"),
            "results": [{
                "function": row.get("function"), "verdict": row.get("verdict"),
                "hits": [item for item in row.get("results") or []
                         if item.get("offset_pc") is not None
                         or item.get("offset_link") is not None],
                "error": row.get("error"),
            } for row in result.get("results") or []],
            "report_json": result.get("report_json"),
            "report_md": result.get("report_md"),
        }
    options = _common(args, ["binary", "rootfs", "host", "port", "bootstrap",
                             "only", "lo", "hi", "timeout"])
    result = dynamic_bof.run_for_folder(folder, **options)
    return {
        "runtime": result.get("runtime"),
        "results": [{
            "function": row.get("function"),
            "result": {key: row.get("result", {}).get(key)
                       for key in ("ok", "threshold", "between", "reason")
                       if key in row.get("result", {})},
        } for row in result.get("results") or []],
        "report_json": result.get("report_json"),
        "report_md": result.get("report_md"),
    }


def observe_tool(args):
    from mango.observation import dynamic_observe

    folder = Path(_resolve(args["run_dir"]))
    options = _common(args, ["binary", "rootfs", "host", "port", "bootstrap",
                             "timeout", "resources", "log_files", "profile",
                             "pack", "run_id"])
    result = dynamic_observe.run_for_folder(folder, **options)
    return {
        "status": result.get("status"),
        "service_started": result.get("service_started"),
        "health_ok": result.get("health_ok"),
        "profile": (result.get("profile") or {}).get("name"),
        "checks_ok": result.get("checks_ok"),
        "checks_total": result.get("checks_total"),
        "resource_count": result.get("resource_count"),
        "resource_consistent": result.get("resource_consistent"),
        "resource_mismatch": result.get("resource_mismatch"),
        "errors": result.get("errors"),
        "report_json": result.get("report_json"),
        "report_md": result.get("report_md"),
        "report_html": result.get("report_html"),
        "pack": result.get("pack"),
    }


HANDLERS = {
    "validate": validate_tool,
    "routes": routes_tool,
    "bof": bof_tool,
    "observe": observe_tool,
}


def main():
    request = json.load(sys.stdin)
    tool = request.get("tool")
    arguments = request.get("arguments") or {}
    handler = HANDLERS.get(tool)
    if handler is None:
        raise ValueError(f"unknown dynamic plugin tool: {tool}")
    result = handler(arguments)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()

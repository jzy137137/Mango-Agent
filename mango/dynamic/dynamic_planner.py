"""Deterministic planner for dynamic follow-up work.

Unlike the normal Agent loop, this planner never asks a model to choose a
tool.  It reads the Study state, decides one deterministic next action, and
executes it:

1. run dynamic validation if the report still has a dynamic queue;
2. if dynamic validation observed a crashing BOF chain, run BOF threshold;
3. optionally run the gdb/cyclic exact-offset probe after the threshold.

It is an additive command (and an optional ``study --plan`` hook).  Existing
static rules and the normal Agent tool-selection flow are not changed.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

SCHEMA = "mango-dynamic-planner/1"

DEFAULT_OFFSET_LENGTHS = [128, 256, 512, 768, 896, 1024, 1536, 2048, 3072, 4096]


def _read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _dynamic_results(folder: Path, report: dict) -> list[dict]:
    data = _read_json(folder / "dynamic.json")
    if not isinstance(data, dict):
        data = report.get("dynamic") if isinstance(report.get("dynamic"), dict) else {}
    return [item for item in (data.get("results") or []) if isinstance(item, dict)]


def _bof_candidates(results: list[dict], only: str | None) -> list[dict]:
    candidates = []
    for item in results:
        if str(item.get("sink_category") or "").lower() != "bof":
            continue
        if item.get("verdict") != "dynamic_crash":
            continue
        function = str(item.get("function") or "")
        if only and only.lower() not in function.lower():
            continue
        crash_lengths = []
        for row in item.get("rows") or []:
            result = row.get("result") or {}
            if result.get("status") == "crash":
                value = (row.get("req") or {}).get("value")
                if isinstance(value, str) and value:
                    crash_lengths.append(len(value))
        candidates.append({
            "function": function,
            "chain_index": item.get("chain_index"),
            "source_param": item.get("source_param"),
            "crash_lengths": sorted(set(crash_lengths)),
            "max_crash": max(crash_lengths) if crash_lengths else None,
        })
    return candidates


def _bof_status(folder: Path) -> tuple[bool, bool, list[dict]]:
    path = folder / "bof.json"
    if not path.is_file():
        return False, False, []
    data = _read_json(path, {}) or {}
    rows = [row for row in data.get("results") or [] if isinstance(row, dict)]
    ok = any(bool((row.get("result") or {}).get("ok")) for row in rows)
    return True, ok, rows


def _refresh(state: dict) -> dict:
    folder = Path(state["folder"])
    report_path = folder / "report.json"
    report = _read_json(report_path, {}) or {}
    state["report"] = report
    state["dynamic_done"] = str(report.get("dynamic_validation") or "") == "performed"
    state["dynamic_queue"] = [
        item for item in (report.get("dynamic_queue") or []) if isinstance(item, dict)]
    state["recipe_hints"] = recipe_hints_for_queue(state["dynamic_queue"])
    results = _dynamic_results(folder, report)
    state["dynamic_results"] = results
    state["bof_candidates"] = _bof_candidates(results, state.get("only"))
    bof_exists, bof_ok, bof_rows = _bof_status(folder)
    state["bof_done"] = bof_exists
    state["bof_ok"] = bof_ok
    state["bof_rows"] = bof_rows
    state["offset_done"] = (folder / "bof-offset.json").is_file()
    return state


def recipe_hints_for_queue(queue, recipes=None):
    """Match dynamic-queue handler/source pairs to the learned trigger recipes.

    Handler+source matches win over handler-only matches.  The hints are
    advisory and are never treated as dynamic evidence by themselves.
    """
    from mango.dynamic import trigger_recipes
    recipes = (list(recipes) if recipes is not None
               else trigger_recipes.load_recipes())
    hints = []
    for item in queue or []:
        if not isinstance(item, dict):
            continue
        function = str(item.get("function") or "")
        source_param = str(item.get("source_param") or "")
        chosen = trigger_recipes.recipes_for_queue_item(
            recipes, item, require_source=False)
        if not chosen:
            continue
        exact = [recipe for recipe in chosen
                 if trigger_recipes.source_param_matches(recipe, source_param)]
        hints.append({
            "chain_index": item.get("chain_index"),
            "function": function,
            "source_param": source_param,
            "match_reason": "handler+source" if exact else "handler",
            "recipes": chosen,
        })
    return hints


def _offset_lengths(state: dict) -> list[int]:
    ordered = []
    for candidate in state.get("bof_candidates") or []:
        for length in candidate.get("crash_lengths") or []:
            if length and length not in ordered:
                ordered.append(int(length))
    for length in DEFAULT_OFFSET_LENGTHS:
        if length not in ordered:
            ordered.append(length)
    return ordered


def decide(state: dict) -> dict | None:
    """Return the next deterministic action, or None when nothing remains."""
    attempted = state.setdefault("attempted", set())
    if (not state.get("dynamic_done") and state.get("dynamic_queue")
            and "dyn" not in attempted):
        hints = state.get("recipe_hints") or []
        hint_ids = [str(r.get("id") or "")
                    for hint in hints for r in (hint.get("recipes") or [])
                    if str(r.get("id") or "")]
        return {
            "tool": "dyn",
            "why": ("动态队列尚未执行，先用现有 PoC 做动态验证"
                    + (f"；自动匹配 trigger_recipes: {', '.join(hint_ids)}" if hint_ids else "")),
            "recipe_hints": hints,
            "kwargs": {
                "binary": state.get("binary"), "rootfs": state.get("rootfs"),
                "arch": state.get("arch"), "port": state.get("port"),
                "host": state.get("host"),
                "bootstrap_path": state.get("bootstrap_path"),
                "only": state.get("only"),
                "cmd": state.get("cmd"), "check": state.get("check"),
                "auth": state.get("auth"),
                "max_payloads": state.get("max_payloads", 6),
                "timeout": state.get("timeout", 8.0),
                "one_shot": state.get("one_shot", False),
                "retry_on_error": state.get("retry_on_error", True),
                "use_recipes": bool(hints),
            },
        }
    candidates = state.get("bof_candidates") or []
    if (state.get("dynamic_done") and candidates and not state.get("bof_done")
            and "bof" not in attempted):
        crashes = [item.get("max_crash") for item in candidates
                   if item.get("max_crash") is not None]
        crashes = sorted(int(value) for value in crashes if value)
        hi = crashes[-1] if crashes else int(state.get("bof_hi") or 8192)
        lo = int(state.get("bof_lo") or 32)
        if hi <= lo:
            lo = 0
        functions = ", ".join(item.get("function") or "?" for item in candidates[:5])
        return {
            "tool": "bof",
            "why": f"动态验证观察到 BOF 崩溃（{functions}），做最小崩溃阈值",
            "kwargs": {
                "binary": state.get("binary"), "rootfs": state.get("rootfs"),
                "arch": state.get("arch"), "port": state.get("port"),
                "host": state.get("host"),
                "bootstrap_path": state.get("bootstrap_path"),
                "only": state.get("only"), "lo": lo, "hi": hi,
                "timeout": state.get("timeout", 8.0),
            },
        }
    if (state.get("bof_ok") and state.get("offset_enabled")
            and not state.get("offset_done") and "bof-offset" not in attempted):
        return {
            "tool": "bof-offset",
            "why": "BOF 阈值已命中，继续用 gdb/cyclic 探测精确偏移",
            "kwargs": {
                "binary": state.get("binary"), "rootfs": state.get("rootfs"),
                "arch": state.get("arch"), "port": state.get("port"),
                "host": state.get("host"),
                "bootstrap_path": state.get("bootstrap_path"),
                "only": state.get("only"), "lengths": _offset_lengths(state),
                "timeout": state.get("timeout", 8.0),
                "ready_timeout": state.get("ready_timeout", 12.0),
            },
        }
    return None


def _summary_for(tool: str, result: dict) -> dict:
    if tool == "dyn":
        measurements = result.get("measurements") or {}
        return {
            "runtime": measurements.get("runtime"), "counts": result.get("counts"),
            "verdicts": result.get("verdicts"),
            "report_json": result.get("report_json"),
            "report_md": result.get("report_md"),
        }
    if tool == "bof":
        return {
            "runtime": result.get("runtime"),
            "results": [{
                "function": row.get("function"),
                "result": {key: (row.get("result") or {}).get(key)
                           for key in ("ok", "threshold", "between", "reason")
                           if key in (row.get("result") or {})},
            } for row in result.get("results") or []],
            "report_json": result.get("report_json"),
            "report_md": result.get("report_md"),
        }
    if tool == "bof-offset":
        return {
            "gdb": result.get("gdb"),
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
    return {}


def _execute(state: dict, action: dict) -> dict:
    folder = Path(state["folder"])
    kwargs = {key: value for key, value in (action.get("kwargs") or {}).items()
              if value is not None}
    tool = action["tool"]
    if tool == "dyn":
        from mango.dynamic import dynamic_runner
        kwargs.pop("config", None)
        result = dynamic_runner.run_for_folder(folder, {}, **kwargs)
    elif tool == "bof":
        from mango.dynamic import dynamic_bof
        result = dynamic_bof.run_for_folder(folder, **kwargs)
    elif tool == "bof-offset":
        from mango.dynamic import dynamic_bof_offset
        result = dynamic_bof_offset.run_for_folder(folder, **kwargs)
    else:
        raise ValueError(f"planner 不知道如何执行 {tool}")
    return _summary_for(tool, result)


def _stop_reason(state: dict) -> str:
    attempted = state.get("attempted") or set()
    if not state.get("dynamic_done"):
        if "dyn" in attempted:
            return "动态验证未完成（见步骤错误或 dynamic_validation 状态）"
        if not state.get("dynamic_queue"):
            return "dynamic_queue 为空，没有可自动验证的动态链"
        return "动态队列尚未执行"
    if state.get("bof_candidates") and not state.get("bof_done"):
        if "bof" in attempted:
            return "BOF 阈值步骤未产生可用结果"
        return "BOF 阈值尚未执行"
    if state.get("bof_ok"):
        if not state.get("offset_enabled"):
            return "BOF 阈值已完成；未开启精确偏移（--offset）"
        if state.get("offset_done"):
            return "精确偏移步骤已完成（命中情况见 bof-offset.json）"
        if "bof-offset" in attempted:
            return "精确偏移未命中或执行失败"
        return "精确偏移尚未执行"
    if state.get("bof_candidates"):
        return "BOF 阈值未命中或未取得可信结果"
    return "没有带动态崩溃证据的 BOF 链"


def _write_section(result: dict) -> str:
    lines = ["<!-- MANGO:PLANNER:BEGIN -->", "## 确定性 planner", "",
             f"- 停止原因：{result.get('stop_reason')}",
             f"- 执行步骤：{len(result.get('steps') or [])}",
             "- 步骤与结果见 [planner.json](planner.json) / [planner.md](planner.md)。",
             "", "<!-- MANGO:PLANNER:END -->"]
    return "\n".join(lines)


def _attach_report(folder: Path, result: dict, json_path: Path, md_path: Path) -> None:
    report_path = folder / "report.json"
    report = _read_json(report_path)
    if not isinstance(report, dict):
        return
    report["planner"] = {
        "schema": SCHEMA, "stop_reason": result.get("stop_reason"),
        "steps": [{"step": step.get("step"), "tool": step.get("tool"),
                   "ok": step.get("ok"), "error": step.get("error")}
                  for step in result.get("steps") or []],
        "report_json": str(json_path), "report_md": str(md_path),
    }
    _write_json(report_path, report)
    md_file = folder / "report.md"
    if md_file.is_file():
        text = md_file.read_text(encoding="utf-8")
        begin, end = "<!-- MANGO:PLANNER:BEGIN -->", "<!-- MANGO:PLANNER:END -->"
        if begin in text and end in text:
            before, rest = text.split(begin, 1)
            text = before + rest.split(end, 1)[1]
        md_file.write_text(text.rstrip() + "\n\n" + _write_section(result) + "\n",
                           encoding="utf-8")


def run_for_folder(folder, *, binary: str | None = None, rootfs: str | None = None,
                   arch: str | None = None, port: int = 80,
                   host: str = "127.0.0.1", bootstrap_path: str | None = None,
                   only: str | None = None, timeout: float = 8.0,
                   cmd: str | None = None, check: str | None = None,
                   auth: str | None = None,
                   one_shot: bool = False, retry_on_error: bool = True,
                   max_payloads: int = 6, bof_lo: int = 32,
                   bof_hi: int = 8192, offset: bool = False,
                   max_steps: int = 4, log=print) -> dict:
    folder = Path(folder)
    report_path = folder / "report.json"
    if not report_path.is_file():
        raise ValueError(f"{folder} 不是 study 运行目录（缺少 report.json）")
    report = _read_json(report_path, {}) or {}
    binary_value = str(Path(binary).resolve()) if binary else report.get("binary")
    if not binary_value or not Path(binary_value).is_file():
        raise ValueError("二进制不存在；请用 --binary 指定")
    if not rootfs:
        try:
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(Path(binary_value))
            rootfs = str(located) if located else None
        except Exception:                                  # noqa: BLE001
            rootfs = None
    if not rootfs or not Path(rootfs).is_dir():
        raise ValueError("确定性 planner 需要 rootfs（--rootfs 或可自动定位的目录）")
    state = {
        "folder": str(folder), "binary": binary_value, "rootfs": str(rootfs),
        "arch": arch, "port": port, "host": host,
        "bootstrap_path": bootstrap_path, "only": only, "timeout": timeout,
        "cmd": cmd, "check": check, "auth": auth,
        "one_shot": one_shot, "retry_on_error": retry_on_error,
        "max_payloads": max_payloads, "bof_lo": bof_lo, "bof_hi": bof_hi,
        "offset_enabled": bool(offset), "ready_timeout": max(10.0, timeout),
        "attempted": set(), "steps": [],
    }
    _refresh(state)
    started = time.time()
    max_steps = max(1, int(max_steps))
    last_error = ""
    for step_no in range(1, max_steps + 1):
        action = decide(state)
        if action is None:
            break
        tool = action["tool"]
        log(f"[plan {step_no}] {tool}: {action['why']}")
        ok = True
        error = ""
        summary = {}
        try:
            summary = _execute(state, action)
            log(f"[plan {step_no}] 完成 {tool}")
        except Exception as exc:                            # noqa: BLE001
            ok = False
            error = f"{type(exc).__name__}: {exc}"
            last_error = error
            log(f"[plan {step_no}] 失败 {tool}: {error}")
        state.setdefault("attempted", set()).add(tool)
        state["steps"].append({
            "step": step_no, "tool": tool, "why": action["why"],
            "ok": ok, "error": error, "summary": summary,
            **({"recipe_hints": action["recipe_hints"]}
               if "recipe_hints" in action else {}),
            **({"use_recipes": bool((action.get("kwargs") or {}).get("use_recipes"))}
               if tool == "dyn" else {}),
        })
        _refresh(state)
        if not ok:
            break
    else:
        if decide(state) is not None:
            last_error = f"达到最大步骤数 {max_steps}"
    stop_reason = (f"步骤失败：{last_error}" if last_error
                   else _stop_reason(state))
    result = {
        "schema": SCHEMA, "mode": "deterministic",
        "folder": str(folder), "binary": binary_value, "rootfs": str(rootfs),
        "arch": arch, "host": host, "port": port,
        "bootstrap_path": bootstrap_path, "only": only,
        "offset_enabled": bool(offset), "steps": state["steps"],
        "stop_reason": stop_reason, "generated_at": time.time(),
        "elapsed": round(time.time() - started, 2),
        "note": "这是确定性规则 planner，不调用模型；结果仍受环境、载荷和单条链覆盖范围限制。",
    }
    json_path = folder / "planner.json"
    md_path = folder / "planner.md"
    _write_json(json_path, result)
    lines = ["# 确定性 planner", "",
             f"- 目标：`{binary_value}`",
             f"- 停止原因：{stop_reason}",
             f"- 用时：{result['elapsed']}s；步骤：{len(state['steps'])}", "",
             "> 本页记录规则 planner 自动调用了哪些工具；它不调用模型，"
             "也不会把未命中说成安全或成功。", ""]
    for step in state["steps"]:
        status = "完成" if step["ok"] else f"失败（{step['error']}）"
        lines += [f"## {step['step']}. `{step['tool']}` — {status}", "",
                  f"- 原因：{step['why']}",
                  f"- 摘要：`{json.dumps(step.get('summary') or {}, ensure_ascii=False)}`", ""]
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result["report_json"] = str(json_path)
    result["report_md"] = str(md_path)
    _write_json(json_path, result)
    _attach_report(folder, result, json_path, md_path)
    try:
        from mango.dynamic import dynamic_report
        generated = dynamic_report.generate(folder)
        result["dynamic_report"] = generated.get("report_html")
    except Exception as exc:                              # noqa: BLE001
        result["dynamic_report_error"] = f"{type(exc).__name__}: {exc}"
    return result

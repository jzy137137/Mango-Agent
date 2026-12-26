"""Record whether a dynamic-test request reaches the target handler/sink.

This is an optional diagnostic layer. It runs a request under qemu-user with
the gdb stub enabled and sets breakpoints at known static addresses.  It
records breakpoint hits but never changes a chain verdict: "reached" means
only that execution reached an address, not that the vulnerable sink
consumed attacker input.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from mango.dynamic import dynamic_bof_offset as offset_probe
from mango.dynamic import dynamic_runner

SCHEMA = "mango-dynamic-reachability/1"
HIT_PREFIX = "MANGO_REACH_HIT "
ROLES = ("handler", "source", "sink_wrapper")
FUNCTION_ROLES = ("source_function", "sink_function", "source_sink_function")


def parse_address(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    text = str(value or "").strip()
    if not text:
        return None
    if text.lower().startswith("sub_"):
        text = text[4:]
    try:
        number = int(text, 16) if not text.lower().startswith("0x") else int(text, 0)
    except ValueError:
        return None
    return number if number > 0 else None


def breakpoints_for(report: dict, result: dict) -> dict[str, int]:
    """Extract addresses from static metadata without guessing symbols."""
    points: dict[str, int] = {}
    handler = parse_address(result.get("address") or report.get("address"))
    if handler:
        points["handler"] = handler
    source = parse_address(result.get("source"))
    if source:
        points["source"] = source
    chains = (report.get("flow") or {}).get("chains") or []
    chain_index = result.get("chain_index")
    if isinstance(chain_index, int) and 0 <= chain_index < len(chains):
        chain = chains[chain_index]
        sink = (chain.get("sink") or {})
        wrapper = parse_address(sink.get("wrapper") or sink.get("api"))
        if wrapper and wrapper != points.get("handler"):
            points["sink_wrapper"] = wrapper
        source_info = chain.get("source") or {}
        source_fn = parse_address(
            (source_info.get("location") or {}).get("function_address")
            or source_info.get("function_address"))
        sink_fn = parse_address(sink.get("function_address")
                                or (sink.get("location") or {}).get("function_address"))
        if (source_fn and sink_fn and source_fn == sink_fn
                and "source" not in points and "sink_wrapper" not in points
                and source_fn != handler):
            points["source_sink_function"] = source_fn
        else:
            if ("source" not in points and source_fn and source_fn != handler
                    and source_fn != points.get("sink_wrapper")):
                points["source_function"] = source_fn
            if ("sink_wrapper" not in points and sink_fn and sink_fn != handler
                    and sink_fn != points.get("source")):
                points["sink_function"] = sink_fn
    return points


def gdb_script(points: dict[str, int], arch: str, gport: int) -> str:
    gdb_arch, endian = offset_probe.gdb_settings(arch)
    lines = [
        "set pagination off",
        "set confirm off",
        "set breakpoint pending on",
    ]
    if gdb_arch:
        lines.append(f"set architecture {gdb_arch}")
    lines += [
        f"set endian {endian}",
        f"target remote :{gport}",
    ]
    for index, (role, address) in enumerate(points.items(), start=1):
        lines += [
            f"break *0x{int(address):x}",
            f"commands {index}",
            "  silent",
            f'  printf "{HIT_PREFIX}{role}\\n"',
            "  continue",
            "end",
        ]
    lines.append("continue")
    return "\n".join(lines) + "\n"


def count_hits(text: str, roles=ROLES) -> dict[str, int]:
    counts = {role: 0 for role in roles}
    for match in re.finditer(r"MANGO_REACH_HIT\s+([A-Za-z0-9_]+)", str(text or "")):
        role = match.group(1)
        if role in counts:
            counts[role] += 1
    return counts


def _tail_text(path: str, limit: int = 200000) -> str:
    try:
        with open(path, "rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - limit))
            return stream.read().decode("utf-8", "replace")
    except OSError:
        return ""


def probe_request(request: dict, runtime: dict, *, gdb_exe: str, arch: str,
                  host: str, port: int, bootstrap_path: str | None,
                  points: dict[str, int], timeout: float = 6.0,
                  ready_timeout: float = 10.0, startup_delay: float = 0.8,
                  startup_args: list[str] | None = None, log=print) -> dict:
    """Send one request under gdb breakpoints and return hit counts."""
    gport = offset_probe._free_port()
    workdir = tempfile.mkdtemp(prefix="mango-reach-")
    gdb_out = os.path.join(workdir, "gdb.txt")
    qemu_out = os.path.join(workdir, "qemu.txt")
    cmd_file = os.path.join(workdir, "reach.gdb")
    qemu_proc = None
    gdb_proc = None
    breakpoints = {role: int(address) for role, address in points.items()
                   if address}
    result = {
        "ok": False, "service_ready": False, "sent": False,
        "bootstrap_cookie": False, "breakpoints": {
            role: f"0x{address:x}" for role, address in breakpoints.items()},
        "hits_before": {role: 0 for role in breakpoints},
        "hits_after": {role: 0 for role in breakpoints},
        "hits": {role: 0 for role in breakpoints},
        "reached": {role: None for role in breakpoints},
        "error": "",
    }
    if not breakpoints:
        result["error"] = "没有可用的断点地址"
        shutil.rmtree(workdir, ignore_errors=True)
        return result
    try:
        Path(cmd_file).write_text(gdb_script(breakpoints, arch, gport),
                                  encoding="utf-8")
        qemu_cmd = [
            "chroot", runtime["root"], runtime["guest_qemu"], "-g", str(gport),
            runtime["guest_bin"],
        ] + list(startup_args or [])
        with open(qemu_out, "wb") as qemu_file:
            qemu_proc = subprocess.Popen(
                qemu_cmd, stdin=subprocess.DEVNULL, stdout=qemu_file,
                stderr=subprocess.STDOUT, cwd=runtime["root"],
                start_new_session=True)
        time.sleep(startup_delay)
        if qemu_proc.poll() is not None:
            result["error"] = "qemu 在 gdb 连接前退出"
            result["qemu_tail"] = _tail_text(qemu_out)
            return result
        gargs = [gdb_exe, "-batch", "-nx", "-x", cmd_file]
        run_argv = gargs
        if shutil.which("script"):
            shell_cmd = " ".join(offset_probe._q(item) for item in gargs)
            run_argv = ["script", "-qec", shell_cmd, "/dev/null"]
        with open(gdb_out, "wb") as gdb_file:
            gdb_proc = subprocess.Popen(
                run_argv, stdin=subprocess.DEVNULL, stdout=gdb_file,
                stderr=subprocess.STDOUT, start_new_session=True)
            ready, cookie, ready_error = offset_probe._wait_service(
                host, port, bootstrap_path, ready_timeout, gdb_proc)
            result["service_ready"] = bool(ready)
            result["bootstrap_cookie"] = bool(cookie)
            if not ready:
                result["error"] = ready_error or "服务没有就绪"
                return result
            time.sleep(0.2)
            before = count_hits(_tail_text(gdb_out), breakpoints)
            result["hits_before"] = before
            sent, send_error = offset_probe._send_payload(
                request, host, port, cookie, timeout)
            result["sent"] = bool(sent)
            if send_error:
                result["error"] = send_error
            time.sleep(0.35)
            result["_gdb_output"] = _tail_text(gdb_out)
            result["ok"] = bool(sent)
    except Exception as exc:                                  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        offset_probe._kill(gdb_proc)
        offset_probe._kill(qemu_proc)
        if "qemu_tail" not in result:
            result["qemu_tail"] = _tail_text(qemu_out)
        if "gdb_tail" not in result:
            result["gdb_tail"] = _tail_text(gdb_out)
        try:
            shutil.rmtree(workdir, ignore_errors=True)
        except OSError:
            pass
    text = result.pop("_gdb_output", "") or result.get("gdb_tail", "")
    after = count_hits(text, breakpoints)
    before = result.get("hits_before") or {role: 0 for role in breakpoints}
    result["hits_after"] = after
    result["hits"] = {
        role: max(0, int(after.get(role, 0)) - int(before.get(role, 0)))
        for role in breakpoints
    }
    if result.get("ok"):
        result["reached"] = {
            role: bool(result["hits"][role]) for role in breakpoints
        }
    else:
        result["reached"] = {role: None for role in breakpoints}
    return result


def _row_label(request: dict) -> dict:
    value = str(request.get("value") or "")
    return {
        "param": request.get("param") or "",
        "method": request.get("method") or "",
        "path": request.get("path") or "",
        "value_length": len(value),
    }


def _chain_summary(rows: list[dict]) -> dict:
    ok_rows = [row for row in rows if (row.get("probe") or {}).get("ok")]
    failed_rows = len(rows) - len(ok_rows)
    out = {
        "rows_checked": len(rows),
        "rows_ok": len(ok_rows),
        "row_errors": failed_rows,
    }
    for role in ROLES + FUNCTION_ROLES:
        applicable = [
            row.get("probe") or {} for row in rows
            if role in ((row.get("probe") or {}).get("breakpoints") or {})]
        hits_rows = sum(
            1 for probe in applicable
            if (probe.get("reached") or {}).get(role))
        if not applicable:
            reached = None
        elif hits_rows:
            reached = True
        elif all(probe.get("ok") for probe in applicable):
            reached = False
        else:
            reached = None
        out[f"{role}_reached"] = reached
        out[f"{role}_hit_rows"] = hits_rows
    # "handler_only" means the handler was observed but the sink was not.
    out["status"] = (
        "not_checked" if not rows else
        "reached_sink" if out["sink_wrapper_reached"] else
        "reached_handler" if out["handler_reached"] else
        "not_reached" if out["handler_reached"] is False else
        "partial"
    )
    return out


def _markdown(result: dict) -> str:
    scope = ", ".join(result.get("verdict_filter") or []) or "all"
    lines = [
        "# 动态验证可达性（gdb 断点）", "",
        f"- 方法：{result.get('method')}",
        f"- 断点数量：{result.get('breakpoint_chains', 0)} 个链 / "
        f"{result.get('breakpoint_rows', 0)} 个请求",
        f"- 范围：{scope}",
        "",
        "> 这只说明请求有没有执行到指定地址；不代表输入污点已到 sink，"
        "也不改变现有动态判定。", "",
    ]
    counts = result.get("counts") or {}
    lines += [
        f"- handler 到达：{counts.get('handler_reached_chains', 0)} 个链；"
        f"未到达：{counts.get('handler_not_reached_chains', 0)} 个链；"
        f"未确认：{counts.get('handler_unknown_chains', 0)} 个链。",
        "", "| 链 | 函数 | 原判定 | handler | source | sink wrapper | 请求/失败 | 状态 |",
        "|---|---|---|---|---|---|---:|---|",
    ]
    for item in result.get("chains") or []:
        summary = item.get("summary") or {}
        lines.append(
            f"| {item.get('chain_index')} | `{item.get('function')}` | "
            f"`{item.get('verdict')}` | {summary.get('handler_reached')} | "
            f"{summary.get('source_reached')} | {summary.get('sink_wrapper_reached')} | "
            f"{summary.get('rows_ok', 0)}/{summary.get('rows_checked', 0)} "
            f"（失败 {summary.get('row_errors', 0)}） | {summary.get('status')} |")
    if result.get("errors"):
        lines += ["", "## 错误", ""] + [f"- {item}" for item in result["errors"]]
    return "\n".join(lines) + "\n"


def _attach(folder: Path, result: dict, json_path: Path, md_path: Path) -> None:
    path = folder / "report.json"
    if not path.is_file():
        return
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    report["reachability"] = {
        "schema": SCHEMA, "method": result.get("method"),
        "counts": result.get("counts"),
        "report_json": str(json_path), "report_md": str(md_path),
        "chains": [{
            "chain_index": item.get("chain_index"),
            "function": item.get("function"),
            "verdict": item.get("verdict"),
            "summary": item.get("summary"),
        } for item in result.get("chains") or []],
    }
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                    encoding="utf-8")


def run_for_folder(folder, *, binary: str | None = None,
                   rootfs: str | None = None, arch: str | None = None,
                   host: str | None = None, port: int | None = None,
                   bootstrap_path: str | None = None, only: str | None = None,
                   verdicts=("dynamic_no_crash", "dynamic_unverified"),
                   row_statuses=("no-crash",), max_rows_per_chain: int | None = None,
                   timeout: float | None = None, ready_timeout: float | None = None,
                   log=print) -> dict:
    """Probe rows of selected dynamic chains and write reachability.json/md."""
    folder = Path(folder)
    dynamic_path = folder / "dynamic.json"
    if not dynamic_path.is_file():
        raise ValueError(f"{folder} 没有 dynamic.json；先跑 agent.py dyn")
    dynamic = json.loads(dynamic_path.read_text(encoding="utf-8"))
    report_path = folder / "report.json"
    report = (json.loads(report_path.read_text(encoding="utf-8"))
              if report_path.is_file() else {})
    m = dynamic.get("measurements") or {}
    binary = str(Path(binary or m.get("binary") or report.get("binary") or "").resolve())
    rootfs = str(Path(rootfs or m.get("rootfs") or "").resolve())
    arch = str(arch or m.get("arch") or report.get("arch") or "")
    host = str(host or m.get("host") or "127.0.0.1")
    port = int(port or m.get("port") or 80)
    bootstrap_path = (bootstrap_path if bootstrap_path is not None
                      else m.get("bootstrap_path"))
    timeout = float(timeout or m.get("timeout") or 6.0)
    if ready_timeout is None:
        ready_timeout = max(10.0, timeout)
    if not Path(binary).is_file():
        raise ValueError(f"二进制不存在：{binary}")
    if not Path(rootfs).is_dir():
        raise ValueError(f"rootfs 不存在：{rootfs}")
    selected = []
    wanted = None if verdicts is None else set(verdicts)
    for item in dynamic.get("results") or []:
        verdict = str(item.get("verdict") or "")
        if wanted is not None and verdict not in wanted:
            continue
        if only and only.lower() not in str(item.get("function") or "").lower():
            continue
        selected.append(item)
    if not selected:
        raise ValueError("没有符合条件的动态链；可放宽 verdict 或改 --only")

    runtime, reason = offset_probe.prepare_runtime(arch, rootfs, binary)
    if not runtime:
        raise ValueError(reason or "无法准备 gdb qemu runtime")
    gdb_exe = offset_probe.find_gdb()
    if not gdb_exe:
        raise ValueError("没有 gdb-multiarch（apt install gdb-multiarch）")
    base_runtime = dynamic_runner.find_runtime(arch, rootfs, binary)
    startup_args = (base_runtime or {}).get("args") or []
    result = {
        "schema": SCHEMA, "method": "gdb-breakpoint",
        "binary": binary, "binary_sha256": dynamic_runner.sha256_file(binary),
        "rootfs": rootfs, "arch": arch, "host": host, "port": port,
        "bootstrap_path": bootstrap_path, "timeout": timeout,
        "gdb": gdb_exe, "verdict_filter": sorted(wanted) if wanted is not None else None,
        "row_statuses": list(row_statuses) if row_statuses else None,
        "only": only, "generated_at": time.time(), "chains": [],
        "errors": [],
        "limitations": [
            "只证明请求执行到断点地址；不证明输入污点或漏洞成立。",
            "sink_wrapper 地址来自静态元数据；未命中不等于该 sink 未执行。",
            "不改变 dynamic.json 中现有链级判定。",
        ],
    }
    for item in selected:
        points = breakpoints_for(report, item)
        rows = []
        candidates = [row for row in item.get("rows") or []
                      if isinstance(row.get("req"), dict)]
        if row_statuses:
            candidates = [row for row in candidates
                          if (row.get("result") or {}).get("status") in row_statuses]
        if max_rows_per_chain is not None:
            candidates = candidates[:max(0, int(max_rows_per_chain))]
        log(f"    可达性 {item.get('function')} 链 {item.get('chain_index')} "
            f"断点 {points}，{len(candidates)} 个请求 …")
        for row in candidates:
            request = row.get("req") or {}
            probe = probe_request(
                request, runtime, gdb_exe=gdb_exe, arch=arch, host=host,
                port=port, bootstrap_path=bootstrap_path, points=points,
                timeout=timeout, ready_timeout=ready_timeout,
                startup_args=startup_args, log=log)
            rows.append({
                "row": len(rows), "request": _row_label(request),
                "original_status": (row.get("result") or {}).get("status"),
                "probe": probe,
            })
            log(f"      {probe.get('error') or 'ok'} hits={probe.get('hits')}")
        summary = _chain_summary(rows)
        result["chains"].append({
            "chain_index": item.get("chain_index"),
            "function": item.get("function"),
            "source_param": item.get("source_param"),
            "endpoint": item.get("endpoint"),
            "verdict": item.get("verdict"),
            "breakpoints": {role: f"0x{address:x}" for role, address in points.items()},
            "rows": rows, "summary": summary,
        })
    chains = result["chains"]
    role_counts = {}
    for role in ROLES + FUNCTION_ROLES:
        role_counts[f"{role}_reached_chains"] = sum(
            1 for c in chains if c["summary"].get(f"{role}_reached") is True)
        role_counts[f"{role}_not_reached_chains"] = sum(
            1 for c in chains if c["summary"].get(f"{role}_reached") is False)
        role_counts[f"{role}_unknown_chains"] = sum(
            1 for c in chains if c["summary"].get(f"{role}_reached") is None)
    result["counts"] = {
        "chains_checked": len(chains),
        "rows_checked": sum(c["summary"]["rows_checked"] for c in chains),
        "rows_ok": sum(c["summary"]["rows_ok"] for c in chains),
        **role_counts,
    }
    result["breakpoint_chains"] = len(chains)
    result["breakpoint_rows"] = result["counts"]["rows_checked"]
    json_path = folder / "reachability.json"
    md_path = folder / "reachability.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    md_path.write_text(_markdown(result), encoding="utf-8")
    _attach(folder, result, json_path, md_path)
    try:
        from mango.dynamic import dynamic_report
        dynamic_report.generate(folder)
    except Exception as exc:                              # noqa: BLE001
        result["report_refresh_error"] = f"{type(exc).__name__}: {exc}"
    return result

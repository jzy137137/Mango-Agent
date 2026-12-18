"""BOF 最小崩溃长度阈值二分（移植自 fwmap exploit.py 的 threshold 部分）。

它不定位精确偏移，只回答「参数多长时开始崩」。真实测到的阈值能说明溢出
至少已经覆盖到控制流相关区域，但不能替代 gdb 精确偏移分析。
"""
from __future__ import annotations

import json
import time
import urllib.parse
from pathlib import Path

from mango.dynamic import dynamic_runner
from mango.dynamic import poc_build

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def cyclic(length: int, alphabet: str = ALPHABET) -> str:
    """与 fwmap 相同的 cyclic 序列（用于载荷取值）。"""
    k = len(alphabet)
    out: list[str] = []
    a = [0] * k

    def db(t: int, p: int) -> None:
        if t > 3:
            if 4 % p == 0:
                out.extend(alphabet[a[j]] for j in range(1, p + 1))
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)

    db(1, 1)
    s = "".join(out)
    while len(s) < length:
        s += s
    return s[:length]


def _with_pattern(base: dict, pattern: str) -> dict:
    """把基础请求里的目标参数换成指定长度的 cyclic 载荷。"""
    request = dict(base)
    request["value"] = pattern
    param = str(base.get("param") or "x")
    headers = dict(base.get("headers") or {})
    channel = str(base.get("channel") or "body").lower()
    if channel == "header":
        headers[param] = pattern
    elif channel == "query":
        parsed = urllib.parse.urlsplit(str(base.get("path") or "/"))
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        replaced = False
        updated = []
        for key, value in pairs:
            if key == param and not replaced:
                updated.append((key, pattern))
                replaced = True
            else:
                updated.append((key, value))
        if not replaced:
            updated.append((param, pattern))
        query = urllib.parse.urlencode(updated)
        request["path"] = parsed.path + (("?" + query) if query else "")
    else:
        body = urllib.parse.urlencode({param: pattern})
        request["body"] = body
        headers["Content-Length"] = str(len(body))
    request["headers"] = headers
    return request


def probe_threshold(runtime: dict | None, make_request, lo: int = 32, hi: int = 8192,
                    send=None, log=print) -> dict:
    """二分找最小会崩的长度；send(req) -> Mango run_request 结果。"""
    if send is None:
        if runtime is None:
            raise ValueError("probe_threshold 需要 send 或 runtime")

        def send(req):
            return dynamic_runner.run_request(req, runtime, timeout=6.0)

    def crashes(n: int) -> tuple[bool, dict]:
        result = send(make_request(cyclic(n)))
        return result.get("status") == "crash", result

    log(f"    二分区间 [{lo}, {hi}] …")
    ok, probe = crashes(hi)
    if not ok:
        return {"ok": False, "reason": f"{hi} 字节仍未崩溃", "probe": probe}

    seen: list[dict] = []
    while hi - lo > 4:
        mid = (lo + hi) // 2
        ok, probe = crashes(mid)
        seen.append({"length": mid, "crash": ok,
                     "stderr": (probe.get("stderr") or "")[-200:]})
        log(f"          {mid:>5} → {'崩' if ok else '不崩'}")
        if ok:
            hi = mid
        else:
            lo = mid
    return {"ok": True, "threshold": hi, "between": [lo, hi], "steps": seen}


def _bof_chains(report: dict, only: str | None = None):
    """从动态验证队列里选 BOF 链；队列没有 BOF 时退回全部 flow 链。"""
    chains = report.get("flow", {}).get("chains") or []
    queue = report.get("dynamic_queue") or []
    out = []
    seen = set()

    def add(item):
        index = item.get("chain_index")
        if not isinstance(index, int) or index in seen or not 0 <= index < len(chains):
            return
        function = str(item.get("function") or report.get("function") or "")
        if only and only.lower() not in function.lower():
            return
        chain = chains[index]
        sink = chain.get("sink") or {}
        if str(sink.get("sink_category") or "").lower() != "bof":
            return
        endpoint = poc_build.endpoint_for(
            report.get("endpoints") or [], function, item.get("address") or "")
        adapted = poc_build.adapt_chain(
            chain, function, item.get("address") or "",
            page_params=(endpoint or {}).get("params"))
        if str(adapted.get("sink_category") or "").lower() != "bof":
            return
        seen.add(index)
        out.append((item, adapted, endpoint))

    for item in queue:
        if isinstance(item, dict):
            add(item)
    if not out:
        for index, chain in enumerate(chains):
            sink = chain.get("sink") or {}
            if str(sink.get("sink_category") or "").lower() == "bof":
                add({"chain_index": index, "function": report.get("function"),
                     "address": report.get("address")})
    return out


def run_for_folder(folder, *, binary: str | None = None, rootfs: str | None = None,
                   arch: str | None = None, port: int = 80,
                   host: str = "127.0.0.1", bootstrap_path: str | None = None,
                   only: str | None = None, lo: int = 32, hi: int = 8192,
                   timeout: float = 6.0, log=print) -> dict:
    folder = Path(folder)
    report_path = folder / "report.json"
    if not report_path.is_file():
        raise ValueError(f"{folder} 不是 study 运行目录（缺少 report.json）")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    binary = str(Path(binary).resolve()) if binary else report.get("binary")
    if not binary or not Path(binary).is_file():
        raise ValueError("二进制不存在；请用 --binary 指定")
    expected = str(report.get("binary_sha256") or "").lower()
    actual = dynamic_runner.sha256_file(binary)
    if expected and expected != actual:
        raise ValueError("二进制哈希与报告不一致；确认目标后再跑阈值")
    if not rootfs:
        try:
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(Path(binary))
            rootfs = str(located) if located else None
        except Exception:                                  # noqa: BLE001
            rootfs = None
    arch = arch or dynamic_runner.guess_arch(binary)
    runtime = dynamic_runner.find_runtime(arch, rootfs, binary)
    if not runtime:
        raise ValueError("没有找到 qemu-user 运行时；Windows 上只能做静态分析")
    selected = _bof_chains(report, only)
    if not selected:
        raise ValueError("没有可跑的 BOF 链；请检查 dynamic_queue 或 --only")

    def send(request):
        return dynamic_runner.run_isolated_request(
            request, runtime, timeout=timeout, host=host,
            bootstrap_path=bootstrap_path)

    rows = []
    for item, adapted, endpoint in selected:
        function = adapted.get("function") or ""
        log(f"\n[*] {function} → {adapted.get('sink')} "
            f"参数 {adapted.get('source_param')}")
        base = poc_build.build_requests(adapted, endpoint, port=port, host=host)[0]

        def make(pattern, _base=base):
            return _with_pattern(_base, pattern)

        result = probe_threshold(runtime, make, lo=lo, hi=hi, send=send, log=log)
        rows.append({
            "chain_index": item.get("chain_index"),
            "function": function,
            "source_param": adapted.get("source_param"),
            "sink": adapted.get("sink"),
            "sink_category": adapted.get("sink_category"),
            "endpoint": (endpoint or {}).get("uri", ""),
            "base_request": base,
            "result": result,
        })
        if result.get("ok"):
            break

    summary = {
        "schema": "mango-bof/1",
        "binary": binary,
        "binary_sha256": actual,
        "rootfs": rootfs,
        "arch": arch,
        "runtime": runtime.get("label"),
        "host": host,
        "port": port,
        "bootstrap_path": bootstrap_path,
        "lo": lo,
        "hi": hi,
        "timeout": timeout,
        "results": rows,
        "generated_at": time.time(),
    }
    json_path = folder / "bof.json"
    md_path = folder / "bof.md"
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# BOF 最小崩溃长度阈值", "",
             f"- 目标：`{binary}`",
             f"- 架构 / 运行时：{arch} / {runtime.get('label')}",
             "",
             "> 阈值 ≠ 精确偏移：中间可能还隔着几个保存寄存器。",
             "> 但它说明「多长就崩」，是可测量、可复现的。", ""]
    for row in rows:
        res = row["result"]
        if res.get("ok"):
            lines.append(f"- `{row['function']}`：最小崩溃长度 **{res['threshold']}** 字节")
        else:
            lines.append(f"- `{row['function']}`：{res.get('reason')}")
    if not rows:
        lines.append("- 没有 BOF 候选链。")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary["report_json"] = str(json_path)
    summary["report_md"] = str(md_path)
    return summary

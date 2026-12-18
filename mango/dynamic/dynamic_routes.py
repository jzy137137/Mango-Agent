"""三对照探测 URL 在固件上是否存在（移植自 fwmap routes.py）。

负对照：随机一条肯定不存在的路径。
正对照：`/`（或调用方指定的静态页），先确认服务确实活着。
候选：与负对照的响应长度/标记不同，才认为路由存在；拿不准时说 unknown。

Mango 的 ServiceSession 会先做 Cookie bootstrap，所以每个探测请求都走
dynamic_runner.run_request(host=..., bootstrap_path=...)，不再硬编码 127.0.0.1。
"""
from __future__ import annotations

import random
import string
from pathlib import Path

from mango.dynamic import dynamic_runner
from mango.dynamic import poc_build

__all__ = ["classify", "paths_from_report", "probe", "probe_target", "signature"]

NOT_FOUND = "not-found"
HANDLER = "handler"
UNKNOWN = "unknown"


def _req(path: str, port: int = 80, host: str = "127.0.0.1",
         method: str = "GET") -> dict:
    """构造一次最小探测请求。默认 GET，避免 POST 把某些 httpd 直接关掉。"""
    body = "x=1" if method == "POST" else ""
    return {
        "method": method, "path": path, "host": host, "port": port,
        "headers": {"Host": f"{host}:{port}",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": str(len(body)),
                    "Connection": "close"},
        "body": body, "param": "x", "value": "1", "function": "<route-probe>",
    }


def signature(resp: str, full_len: int | None = None) -> tuple[int, str]:
    """把响应压成（完整长度, 关键标记）的可比较签名。"""
    body = resp or ""
    low = body.lower()
    marks = []
    for word in ("not found", "404", "err_msg", "no such", "invalid url",
                 "location.assign", "document.location"):
        if word in low:
            marks.append(word)
    return (full_len if full_len is not None else len(body)), ",".join(marks)


def classify(candidate: str, negative: tuple[int, str],
             positive: tuple[int, str], got: tuple[int, str]) -> str:
    """三对照判定；候选与负对照签名相同才算 not-found。"""
    c_len, c_mark = got
    n_len, n_mark = negative
    if not c_len or positive[0] == 0:
        return UNKNOWN
    if abs(c_len - n_len) <= 8 and c_mark == n_mark:
        return NOT_FOUND
    return HANDLER


def _snippet(body, limit: int = 60) -> str:
    if not body:
        return ""
    text = body if isinstance(body, str) else body.decode("latin-1", "replace")
    head = text.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in text else text
    for line in head.splitlines():
        clean = " ".join(line.split())
        if clean:
            return clean[:limit]
    return ""


def paths_from_report(report: dict) -> list[str]:
    """从 Study report.json 的端点映射中收集候选路径。"""
    out: list[str] = []
    seen: set[str] = set()
    for mapping in report.get("endpoints") or []:
        if not isinstance(mapping, dict):
            continue
        uri = str(mapping.get("endpoint") or mapping.get("uri") or "").strip()
        if not uri or "(" in uri or ")" in uri or any(ch.isspace() for ch in uri):
            continue
        if not uri.startswith("/"):
            uri = "/" + uri
        if uri not in seen:
            seen.add(uri)
            out.append(uri)
    return out


def _route_family(path: str) -> str:
    low = str(path or "").lower()
    if low.startswith("/goform/"):
        return "/goform/"
    if low.startswith("/cgi-bin/"):
        return "/cgi-bin/"
    if low.startswith("/cgi/"):
        return "/cgi/"
    return "/"


def probe(paths: list[str], run_request=None, runtime: dict | None = None,
          port: int = 80, timeout: float = 8.0, log=None,
          positive_path: str = "/", host: str = "127.0.0.1",
          bootstrap_path: str | None = None, method: str = "GET") -> dict:
    """对候选路径做三对照探测。

    `run_request(req, runtime, timeout)` 可由调用方注入（测试或复用会话）；
    未提供时使用 Mango 的 one-shot run_request，并带上 host/Cookie 参数。
    """
    log = log or (lambda *a: None)
    if run_request is None:
        if runtime is None:
            raise ValueError("probe 需要 run_request 或 runtime")

        def run_request(req, rt, timeout_=timeout):
            return dynamic_runner.run_isolated_request(
                req, rt, timeout=timeout_, host=host,
                bootstrap_path=bootstrap_path)
    if runtime is None and run_request is not None:
        runtime = {}

    method = str(method or "GET").upper()
    families = []
    for path in paths:
        family = _route_family(path)
        if family not in families:
            families.append(family)
    # Preserve the root negative as the default control, while also using a
    # family-specific bogus path for /goform/ and /cgi-bin/ candidates. Some
    # firmware servers answer an unknown root path and an unknown handler path
    # with completely different responses.
    if "/" not in families:
        families.insert(0, "/")
    negatives = {}
    for family in families:
        bogus = family + "".join(random.choices(string.ascii_lowercase, k=12))
        neg_res = run_request(_req(bogus, port, host, method=method),
                              runtime, timeout)
        neg_sig = signature(neg_res.get("resp") or "", neg_res.get("resp_len"))
        negatives[family] = {
            "path": bogus, "len": neg_sig[0], "mark": neg_sig[1],
            "status": neg_res.get("status"),
        }
        log(f"[routes] 负对照 [{family}] {bogus} → "
            f"{neg_sig[0]}B {neg_sig[1]!r}")
    if positive_path == "/":
        pos_req = poc_build.control_request(port, host=host)
    else:
        pos_req = _req(positive_path, port, host, method="GET")
    pos_res = run_request(pos_req, runtime, timeout)
    pos = signature(pos_res.get("resp") or "", pos_res.get("resp_len"))
    log(f"[routes] 正对照 {positive_path} → {pos[0]}B")

    out: dict[str, dict] = {}
    for path in paths:
        neg = negatives[_route_family(path)]
        res = run_request(_req(path, port, host, method=method), runtime, timeout)
        sig = signature(res.get("resp") or "", res.get("resp_len"))
        verdict = classify(path, (neg["len"], neg["mark"]), pos, sig)
        out[path] = {
            "verdict": verdict, "len": sig[0], "mark": sig[1],
            "status": res.get("status"),
            "snippet": _snippet(res.get("resp") or b""),
        }
        log(f"[routes] {path:40s} {sig[0]:5d}B -> {verdict}")
    root_negative = negatives["/"]
    return {"negative": {"path": root_negative["path"], "len": root_negative["len"],
                         "mark": root_negative["mark"]},
            "negatives": negatives,
            "positive": {"path": positive_path, "len": pos[0]},
            "method": method, "routes": out}


def probe_target(paths: list[str], binary: str, *, rootfs: str | None = None,
                 arch: str | None = None, port: int = 80,
                 timeout: float = 8.0, log=None, positive_path: str = "/",
                 host: str = "127.0.0.1",
                 bootstrap_path: str | None = None, method: str = "GET") -> dict:
    """按 Mango 的 qemu-user 运行时起服务并探测。"""
    arch = arch or dynamic_runner.guess_arch(binary)
    if not rootfs:
        try:
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(Path(binary))
            rootfs = str(located) if located else None
        except Exception:                                  # noqa: BLE001
            rootfs = None
    runtime = dynamic_runner.find_runtime(arch, rootfs, binary)
    if not runtime:
        raise ValueError("没有找到 qemu-user 运行时；Windows 上只能做静态分析")
    result = probe(paths, run_request=None, runtime=runtime, port=port,
                   timeout=timeout, log=log, positive_path=positive_path,
                   host=host, bootstrap_path=bootstrap_path, method=method)
    result["runtime"] = runtime.get("label")
    result["path_count"] = len(paths)
    return result

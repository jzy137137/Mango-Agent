"""Support-profile service health observation and HTML report.

This is an additive dynamic-observation mode.  It verifies the target ELF
SHA-256 against a service profile, starts the service in the same runtime as
``dynamic_observe``, executes the profile's HTTP/resource checks, and writes
``health.json`` / ``health.md`` / ``health.html``.  It never changes static
rules or the normal Agent review loop.
"""
from __future__ import annotations

import hashlib
import html
import http.client
import json
import tempfile
import time
import urllib.parse
from pathlib import Path

from mango.observation import dynamic_observe
from mango.dynamic import dynamic_runner
from mango.observation import login_observe
from mango.observation import observation_registry
from mango.observation import observation
from mango.observation import profile_prepare
from mango.observation import support_profiles

SCHEMA = "mango-profile-health/1"

STATUS_TEXT = {
    "ok": "健康检查全部通过",
    "degraded": "服务可达，但有检查未通过",
    "service-not-listening": "服务没有监听",
    "profile-unavailable": "没有匹配的服务档案或构建不匹配",
}

OUTCOME_TEXT = {
    "page_ok": "页面/状态符合档案",
    "login_page": "到达档案标记的登录页",
    "other_page": "收到响应，但页面不符合档案",
    "resource_ok": "响应与解包文件一致",
    "resource_mismatch": "响应内容与解包文件不一致",
    "resource_partial": "响应不完整，无法完成一致性比较",
    "resource_missing": "解包目录中没有预期资源文件",
    "timeout": "等待响应超时",
    "refused": "连接被拒绝",
    "disconnected": "发出请求后连接断开",
    "request_error": "请求失败",
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _expected_file(root: Path, check: dict) -> dict | None:
    rel = str(check.get("expect_file") or "").lstrip("/")
    if not rel:
        return None
    path = dynamic_observe._safe_under(root, rel)
    if path is None or not path.is_file():
        return {"rel": rel, "missing": True}
    data = path.read_bytes()
    return {"rel": rel, "size": len(data), "sha256": _sha256_bytes(data)}


def _error_kind(exc: Exception) -> str:
    text = str(exc).lower()
    if isinstance(exc, TimeoutError) or "timed out" in text:
        return "timeout"
    if "refused" in text:
        return "refused"
    if "remote end closed" in text or "disconnected" in text:
        return "disconnected"
    return "request_error"


def _request(session, check: dict, timeout: float, expected: dict | None) -> dict:
    method = str(check.get("method") or "GET").upper()
    path = str(check.get("path") or "/")
    if not path.startswith("/"):
        path = "/" + path
    max_bytes = max(8 * 1024 * 1024, int((expected or {}).get("size") or 0) + 1)
    headers = {
        "Host": f"{session.host}:{session.port}",
        "Connection": "close",
        "Accept-Encoding": "identity",
    }
    cookie = getattr(session, "cookie", "")
    if cookie:
        headers["Cookie"] = cookie
    extra_headers = check.get("headers") or {}
    if isinstance(extra_headers, dict):
        headers.update({str(key): str(value) for key, value in extra_headers.items()})
    body = check.get("body")
    if body is None and check.get("form"):
        body = urllib.parse.urlencode(check["form"])
    if body is not None and not isinstance(body, (bytes, bytearray)):
        body = str(body).encode("utf-8")
    if method in {"POST", "PUT", "PATCH"} and body is not None:
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    started = time.time()
    connection = None
    try:
        connection = http.client.HTTPConnection(
            session.host, int(session.port), timeout=timeout)
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        declared_raw = response.getheader("Content-Length")
        declared = int(declared_raw) if str(declared_raw or "").isdigit() else None
        raw = response.read(max_bytes + 1)
        truncated = len(raw) > max_bytes
        body_bytes = raw[:max_bytes]
        if declared is not None and len(body_bytes) < declared:
            truncated = True
        return {
            "http_status": response.status, "body": body_bytes,
            "resp_len": len(body_bytes), "truncated": truncated,
            "content_length": declared, "elapsed": round(time.time() - started, 2),
            "server": response.getheader("Server") or "", "error": "",
            "error_kind": "",
        }
    except Exception as exc:                              # noqa: BLE001
        return {
            "http_status": None, "body": b"", "resp_len": 0,
            "truncated": False, "content_length": None,
            "elapsed": round(time.time() - started, 2), "server": "",
            "error": f"{type(exc).__name__}: {exc}",
            "error_kind": _error_kind(exc),
        }
    finally:
        if connection is not None:
            connection.close()


def _page_outcome(check: dict, fetched: dict) -> tuple[str, list[str]]:
    body = fetched.get("body") or b""
    text = body.decode("latin-1", "replace").upper()
    markers = [str(item).upper() for item in (check.get("markers") or [])]
    login_markers = [str(item).upper() for item in (check.get("login_markers") or [])]
    found = [item for item in (check.get("markers") or [])
             if str(item).upper() in text]
    if any(item in text for item in login_markers):
        return "login_page", found
    if any(item in text for item in markers):
        return "page_ok", found
    accept = [int(item) for item in (check.get("accept_status") or [])
              if str(item).isdigit()]
    if accept and fetched.get("http_status") in accept:
        return "page_ok", found
    return "other_page", found


def _resource_outcome(expected: dict | None, fetched: dict) -> str | None:
    if expected is None:
        return None
    if expected.get("missing"):
        return "resource_missing"
    if fetched.get("truncated"):
        return "resource_partial"
    body = fetched.get("body") or b""
    if (len(body) == expected.get("size")
            and _sha256_bytes(body) == expected.get("sha256")):
        return "resource_ok"
    return "resource_mismatch"


def _evaluate_check(root: Path, check: dict, fetched: dict) -> dict:
    expected = _expected_file(root, check)
    page_outcome, markers_found = _page_outcome(check, fetched)
    resource_outcome = _resource_outcome(expected, fetched)
    if fetched.get("http_status") is None:
        outcome = fetched.get("error_kind") or "request_error"
        page_outcome = "not_run"
        resource_outcome = None
        ok = False
    elif resource_outcome is not None:
        outcome = resource_outcome
        ok = resource_outcome == "resource_ok"
    else:
        outcome = page_outcome
        ok = page_outcome in ("page_ok", "login_page")
    if ok and check.get("ok_text"):
        outcome_text = str(check["ok_text"])
    else:
        outcome_text = OUTCOME_TEXT.get(outcome, outcome)
    body = fetched.get("body") or b""
    return {
        "id": str(check.get("id") or ""),
        "method": str(check.get("method") or "GET").upper(),
        "path": str(check.get("path") or "/"),
        "ok": bool(ok), "outcome": outcome, "outcome_text": outcome_text,
        "page_outcome": page_outcome, "resource_outcome": resource_outcome,
        "http_status": fetched.get("http_status"),
        "resp_len": fetched.get("resp_len", 0),
        "truncated": bool(fetched.get("truncated")),
        "elapsed": fetched.get("elapsed"),
        "error": fetched.get("error") or "",
        "server": fetched.get("server") or "",
        "response_sha256": _sha256_bytes(body) if body else None,
        "expect_file": (expected or {}).get("rel"),
        "expected_size": (expected or {}).get("size"),
        "expected_sha256": (expected or {}).get("sha256"),
        "resource_missing": bool((expected or {}).get("missing")),
        "resource_match": (resource_outcome == "resource_ok"
                           if resource_outcome is not None else None),
        "markers_found": markers_found,
        "snippet": " ".join(body[:240].decode("latin-1", "replace").split()),
    }


def _profile_meta(profile: dict, binary: str, actual: str,
                  build_verified: bool) -> dict:
    firmware = profile.get("firmware") or {}
    return {
        "name": profile.get("name"),
        "version": profile.get("version", 1),
        "display": profile.get("display", profile.get("name")),
        "model": firmware.get("model"),
        "arch": profile.get("arch"),
        "binary": binary,
        "expected_sha256": firmware.get("elf_sha256"),
        "program_sha256": actual,
        "build_verified": bool(build_verified),
        "profile_digest": support_profiles.profile_digest(profile),
        "notes": profile.get("notes") or "",
    }


def _profile_summary(profile: dict) -> dict:
    firmware = profile.get("firmware") or {}
    return {
        "name": profile.get("name"), "version": profile.get("version", 1),
        "display": profile.get("display"), "model": firmware.get("model"),
        "arch": profile.get("arch"),
        "expected_sha256": firmware.get("elf_sha256"),
        "model_binary": firmware.get("binary"),
        "profile_digest": support_profiles.profile_digest(profile),
    }


def _observation_html(result: dict) -> str:
    observation = result.get("observation")
    if not isinstance(observation, dict):
        return ""
    esc = html.escape
    operation = observation.get("operation") or {}
    log = observation.get("log") or {}
    outcome = observation.get("result") or {}
    channel = log.get("channel") or {}
    complete = bool(observation.get("observation_ok"))
    badge = "pass" if complete else "fail"
    rows = []

    def add(label: str, value: str) -> None:
        rows.append(
            f"<tr><th>{esc(str(label))}</th><td>{value}</td></tr>")

    path = str(operation.get("path") or "")
    add("观察项", f"{esc(str(observation.get('id') or ''))} "
                  f"{esc(str(observation.get('title') or ''))}")
    add("操作", f"{esc(str(operation.get('kind') or ''))} "
                f"<span class='mono'>{esc(path)}</span>")
    status = operation.get("status")
    request_text = ("未收到响应" if status is None else
                    f"HTTP {esc(str(status))}，{esc(str(operation.get('bytes') or 0))} 字节")
    add("请求", request_text)
    auth_text = "登录成功" if operation.get("authenticated") else "未确认登录成功"
    if operation.get("success_marker"):
        auth_text += f"（成功标记：{operation.get('success_marker')}）"
    add("认证", esc(auth_text))
    if operation.get("basis"):
        add("操作依据", esc(str(operation.get("basis"))))
    add("日志源",
        f"<span class='mono'>{esc(str(log.get('source') or ''))}</span>；"
        f"{esc(str(log.get('bytes') or 0))} 字节，"
        f"{esc(str(log.get('lines') or 0))} 行，"
        f"应用行 {esc(str(log.get('app_lines') or 0))} 行")
    channel_text = "通过" if channel.get("ok") else "未核实"
    if channel.get("configured"):
        channel_text = ("通过" if channel.get("ok") else "未通过") + \
            f"（请求前={channel.get('pre')}，请求后={channel.get('post')}）"
    if channel.get("reason"):
        channel_text += f"；{channel.get('reason')}"
    add("采集通道自检", esc(channel_text))
    window = log.get("window") or {}
    window_bits = [
        f"偏移 {window.get('start', 0)}–{window.get('end', 0)}",
        f"新增 {window.get('lines', 0)} 行",
    ]
    if log.get("window_text"):
        window_bits.append(str(log.get("window_text")))
    add("操作窗口", esc("；".join(window_bits)))
    collector = log.get("collector") or {}
    if collector:
        collector_text = str(collector.get("cmd") or collector.get("binary") or "")
        if collector.get("exit") is not None:
            collector_text += f"，退出码 {collector.get('exit')}"
        if collector.get("error"):
            collector_text += f"，错误：{collector.get('error')}"
        add("采集器", esc(collector_text))
    add("本次观察",
        f"<span class='mono'>{esc(str(outcome.get('kind') or ''))}</span>；"
        f"{esc(str(outcome.get('text') or ''))}")
    add("关联事件", esc(str(observation.get("related_events") or 0)))
    if observation.get("coverage"):
        add("覆盖范围", esc(str(observation.get("coverage"))))
    events_html = ""
    events = outcome.get("events") or []
    if events:
        event_rows = []
        for event in events[:10]:
            event_rows.append(
                "<tr>"
                f"<td>{esc(str(event.get('line') or ''))}</td>"
                f"<td>{esc(str(event.get('field') or ''))}</td>"
                f"<td>{esc(str(event.get('kind') or ''))}</td>"
                f"<td>{esc(str(event.get('detail') or ''))}</td>"
                f"<td class='mono'>{esc(str(event.get('excerpt') or ''))}</td>"
                "</tr>")
        events_html = (
            "<h3>可归属事件</h3><table><tr><th>行</th><th>字段</th><th>判断</th>"
            "<th>说明</th><th>日志摘录</th></tr>" + "".join(event_rows)
            + "</table>")
    errors = observation.get("errors") or []
    errors_html = ""
    if errors:
        errors_html = ("<h3>观察错误</h3><ul>" + "".join(
            f"<li>{esc(str(item))}</li>" for item in errors) + "</ul>")
    evidence_html = ""
    evidence_lines = log.get("evidence_lines") or []
    if evidence_lines:
        shown = evidence_lines[:200]
        numbered = "".join(
            f"{index:>4}  {line}\n"
            for index, line in enumerate(shown, start=1))
        more = ""
        if len(evidence_lines) > len(shown):
            more = (f"<p class='muted'>仅显示前 {len(shown)} 行；"
                    f"完整日志见 health.json（共 {len(evidence_lines)} 行）。</p>")
        evidence_html = (
            "<h3>日志证据（已脱敏）</h3>"
            f"<pre>{esc(numbered)}</pre>{more}")
    return (
        "<h2>登录与系统日志观察</h2>"
        f"<div class=\"card\"><b>{esc(str(observation.get('title') or ''))}</b> "
        f"<span class=\"badge {badge}\">"
        f"{'观察完整' if complete else '观察未完成'}</span></div>"
        f"<table>{''.join(rows)}</table>{events_html}{evidence_html}{errors_html}")


def _observation_markdown(result: dict) -> list[str]:
    observation = result.get("observation")
    if not isinstance(observation, dict):
        return []
    operation = observation.get("operation") or {}
    log = observation.get("log") or {}
    outcome = observation.get("result") or {}
    channel = log.get("channel") or {}
    lines = ["## 登录与系统日志观察", "",
             f"- 观察项：`{observation.get('id') or ''}` "
             f"{observation.get('title') or ''}",
             f"- 观察完整：{bool(observation.get('observation_ok'))}",
             f"- 操作：`{operation.get('kind') or ''}` "
             f"`{operation.get('path') or ''}`",
             f"- 请求："
             + ("未收到响应" if operation.get("status") is None else
                f"HTTP {operation.get('status')}，{operation.get('bytes') or 0} 字节"),
             f"- 认证：{'登录成功' if operation.get('authenticated') else '未确认登录成功'}",
             f"- 操作依据：{operation.get('basis') or ''}",
             f"- 日志源：`{log.get('source') or ''}`；"
             f"{log.get('bytes') or 0} 字节，{log.get('lines') or 0} 行，"
             f"应用行 {log.get('app_lines') or 0} 行",
             f"- 采集通道自检：{'通过' if channel.get('ok') else '未核实'}"
             + (f"（请求前={channel.get('pre')}，请求后={channel.get('post')}）"
                if channel.get("configured") else ""),
             f"- 本次观察：`{outcome.get('kind') or ''}` "
             f"{outcome.get('text') or ''}",
             f"- 关联事件：{observation.get('related_events') or 0}"]
    if observation.get("coverage"):
        lines.append(f"- 覆盖范围：{observation.get('coverage')}")
    for event in (outcome.get("events") or [])[:10]:
        lines.append(
            f"- 事件行 {event.get('line')}：字段 `{event.get('field')}` / "
            f"`{event.get('kind')}` — {event.get('excerpt') or ''}")
    evidence_lines = log.get("evidence_lines") or []
    if evidence_lines:
        lines += ["", "日志证据（已脱敏，前 40 行）：", "", "```"]
        lines += [str(line) for line in evidence_lines[:40]]
        lines += ["```"]
        if len(evidence_lines) > 40:
            lines.append(
                f"- 其余 {len(evidence_lines) - 40} 行见 health.json。")
    if observation.get("errors"):
        lines += ["", "观察错误："] + [f"- {item}" for item in observation["errors"]]
    lines.append("")
    return lines


def _health_html(result: dict) -> str:
    esc = html.escape
    checks = result.get("checks") or []
    profile = result.get("profile") or {}
    status = str(result.get("status") or "unknown")
    status_text = STATUS_TEXT.get(status, status)
    rows = []
    for check in checks:
        classes = "pass" if check.get("ok") else "fail"
        resource = ""
        if check.get("expect_file"):
            resource = (f"{esc(str(check.get('resource_outcome') or ''))}<br>"
                        f"<span class='muted'>{esc(str(check.get('expect_file')))}</span>")
        markers = ", ".join(str(item) for item in check.get("markers_found") or [])
        detail = check.get("outcome_text") or ""
        if check.get("error"):
            detail = f"{detail} ({check['error']})"
        rows.append(
            f"<tr class='{classes}'><td class='mono'>{esc(str(check.get('id') or ''))}</td>"
            f"<td>{esc(str(check.get('method') or ''))} "
            f"<span class='mono'>{esc(str(check.get('path') or ''))}</span></td>"
            f"<td>{esc(str(check.get('http_status')))}</td>"
            f"<td>{esc(str(check.get('page_outcome') or ''))}<br>"
            f"<span class='muted'>{esc(str(check.get('resp_len')))} B</span></td>"
            f"<td>{resource or '—'}</td>"
            f"<td>{esc(detail)}<br><span class='muted'>{esc(markers)}</span></td></tr>")
    if not rows:
        rows.append("<tr><td colspan='6'>没有执行检查</td></tr>")
    log_tail = esc(str(result.get("service_log_tail") or ""))
    log_rows = []
    for item in result.get("log_files") or []:
        log_rows.append(
            f"<li class='mono'>{esc(str(item.get('path')))}：exists="
            f"{esc(str(item.get('exists')))}，changed={esc(str(item.get('changed')))}，"
            f"{esc(str(item.get('size_before')))} → {esc(str(item.get('size_after')))} B</li>")
    if not log_rows:
        log_rows.append("<li>没有登记 guest 日志文件</li>")
    error_block = ""
    if result.get("errors"):
        error_block = ("<h2>错误</h2><ul>" + "".join(
            f"<li>{esc(str(item))}</li>" for item in result["errors"]) + "</ul>")
    observation_html = _observation_html(result)
    style = """
    body{margin:0;background:#f6f8fb;color:#172033;font:14px/1.65 -apple-system,"Segoe UI",system-ui,sans-serif}
    .wrap{max-width:1080px;margin:0 auto;padding:26px 22px 64px}
    h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 8px}
    .sub{color:#667085;font-size:13px}.card{background:#fff;border:1px solid #e4e7ec;border-radius:8px;padding:16px 18px;margin:16px 0}
    .badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;background:#eef4ff;color:#175cd3}
    .badge.fail{background:#fff1f0;color:#b42318}.badge.pass{background:#ecfdf3;color:#067647}
    table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e4e7ec}
    th{background:#f9fafb;text-align:left;padding:8px 10px;font-size:12px;color:#475467;border-bottom:1px solid #e4e7ec}
    td{padding:8px 10px;border-bottom:1px solid #f2f4f7;vertical-align:top;font-size:13px}
    tr.fail td{background:#fffaf9}.mono{font-family:Consolas,monospace}.muted{color:#98a2b3;font-size:12px}
    pre{background:#101828;color:#f2f4f7;padding:12px;border-radius:6px;overflow:auto;font:12px/1.5 Consolas,monospace;white-space:pre-wrap}
    .note{background:#eff8ff;border-left:3px solid #2e90fa;padding:10px 14px;color:#175cd3;font-size:13px}
    </style>"""
    identity = [
        ("服务档案", profile.get("display") or profile.get("name") or result.get("requested_profile") or ""),
        ("模型", profile.get("model") or ""),
        ("构建校验", "通过" if profile.get("build_verified") else "未通过"),
        ("程序 SHA-256", profile.get("program_sha256") or ""),
        ("档案登记 SHA-256", profile.get("expected_sha256") or ""),
        ("档案摘要", profile.get("profile_digest") or ""),
        ("运行时", result.get("runtime") or ""),
        ("目标", f"{result.get('host','')}:{result.get('port','')}"),
        ("Cookie bootstrap", result.get("bootstrap_path") or "无"),
        ("生成时间", result.get("generated_at_text") or ""),
    ]
    identity_html = "".join(
        f"<tr><th>{esc(str(key))}</th><td class='mono'>{esc(str(value))}</td></tr>"
        for key, value in identity)
    check_total = len(checks)
    check_ok = sum(1 for item in checks if item.get("ok"))
    return (
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        f"<title>Mango 服务健康报告 · {esc(str(profile.get('display') or profile.get('name') or status))}</title>"
        f"{style}</head><body><div class=\"wrap\">"
        f"<h1>Mango 服务健康报告</h1><div class=\"sub\">{esc(status_text)}"
        f" · <span class=\"badge {'pass' if result.get('health_ok') else 'fail'}\">"
        f"{esc(status)}</span></div>"
        f"<div class=\"card\"><b>结果</b>：检查 {check_ok}/{check_total} 通过；"
        f"服务启动 {result.get('service_started')}；"
        f"资源一致 {result.get('resource_consistent')}/{result.get('resource_count')}"
        + ("；登录/日志观察"
           + ("完整" if result.get("observation_ok") else "未完成")
           if result.get("observation") is not None else "")
        + "。</div>"
        f"<h2>身份</h2><table>{identity_html}</table>"
        f"<h2>检查</h2><table><tr><th>检查</th><th>请求</th><th>HTTP</th>"
        f"<th>页面</th><th>资源</th><th>结果</th></tr>{''.join(rows)}</table>"
        f"{observation_html}"
        f"{error_block}"
        f"<h2>服务日志</h2><pre>{log_tail or '（空）'}</pre>"
        f"<h2>guest 日志文件</h2><ul>{''.join(log_rows)}</ul>"
        f"<div class=\"note\" style=\"margin-top:18px\">观察只描述本次服务运行环境；"
        f"资源不一致、连接失败或缺失都按事实记录，不会改变静态结论。"
        f"详细原始数据见 health.json。</div>"
        "</div></body></html>"
    )


def _health_markdown(result: dict) -> str:
    profile = result.get("profile") or {}
    lines = ["# 服务健康报告", "",
             f"- 状态：`{result.get('status')}`",
             f"- 服务档案：{profile.get('display') or profile.get('name') or '未匹配'}",
             f"- 构建校验：{profile.get('build_verified')}",
             f"- 服务启动：{result.get('service_started')}",
             f"- 健康检查：{sum(1 for item in result.get('checks') or [] if item.get('ok'))}"
             f"/{len(result.get('checks') or [])} 通过",
             f"- 资源一致：{result.get('resource_consistent')}/{result.get('resource_count')}",
             f"- 运行时：{result.get('runtime')}；目标 {result.get('host')}:{result.get('port')}",
             "", "> 这是支持档案驱动的动态观察，不是漏洞结论。", ""]
    if result.get("errors"):
        lines += ["## 错误", ""] + [f"- {item}" for item in result["errors"]] + [""]
    lines += ["## 检查", "", "| 检查 | 请求 | HTTP | 页面 | 资源 | 结果 |", "|---|---|---:|---|---|---|"]
    for check in result.get("checks") or []:
        resource = "—"
        if check.get("expect_file"):
            resource = f"{check.get('resource_outcome')} ({check.get('expect_file')})"
        lines.append(
            f"| `{check.get('id')}` | {check.get('method')} `{check.get('path')}` | "
            f"{check.get('http_status')} | {check.get('page_outcome')} | "
            f"{resource} | {check.get('outcome_text')} |")
    lines += _observation_markdown(result)
    lines += ["", "## 服务日志", "", "```", str(result.get("service_log_tail") or "")[:4000], "```"]
    return "\n".join(lines) + "\n"


def _report_section(result: dict) -> str:
    profile = result.get("profile") or {}
    lines = ["<!-- MANGO:HEALTH:BEGIN -->",
             f"## 服务健康报告（{profile.get('display') or profile.get('name') or '未匹配档案'}）", "",
             f"- 状态：`{result.get('status')}`；检查 "
             f"{sum(1 for item in result.get('checks') or [] if item.get('ok'))}/"
             f"{len(result.get('checks') or [])} 通过；"
             f"构建校验：{profile.get('build_verified')}"]
    observation = result.get("observation")
    if isinstance(observation, dict):
        outcome = observation.get("result") or {}
        lines.append(
            f"- 登录/日志观察：`{outcome.get('kind') or ''}`；"
            f"观察完整：{bool(observation.get('observation_ok'))}；"
            f"{outcome.get('text') or ''}")
    lines += [
        "- 详细记录见 [health.html](health.html) / [health.json](health.json) / "
        "[health.md](health.md)。",
        "", "<!-- MANGO:HEALTH:END -->"]
    return "\n".join(lines)


def _attach_report(folder: Path, report_path: Path, report: dict,
                   result: dict, json_path: Path, md_path: Path,
                   html_path: Path) -> None:
    if report_path.is_file():
        report["health"] = {
            "schema": SCHEMA, "status": result.get("status"),
            "health_ok": result.get("health_ok"),
            "service_started": result.get("service_started"),
            "checks_total": len(result.get("checks") or []),
            "checks_ok": sum(1 for item in result.get("checks") or [] if item.get("ok")),
            "resource_count": result.get("resource_count"),
            "resource_consistent": result.get("resource_consistent"),
            "resource_mismatch": result.get("resource_mismatch"),
            "prep": result.get("prep"),
            "observation_ok": result.get("observation_ok"),
            "observation": result.get("observation"),
            "profile": result.get("profile"),
            "report_json": str(json_path), "report_md": str(md_path),
            "report_html": str(html_path),
        }
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                               encoding="utf-8")
        md_file = folder / "report.md"
        if md_file.is_file():
            text = md_file.read_text(encoding="utf-8")
            begin, end = "<!-- MANGO:HEALTH:BEGIN -->", "<!-- MANGO:HEALTH:END -->"
            if begin in text and end in text:
                before, rest = text.split(begin, 1)
                text = before + rest.split(end, 1)[1]
            md_file.write_text(text.rstrip() + "\n\n" + _report_section(result) + "\n",
                               encoding="utf-8")


def _write_outputs(folder: Path, report_path: Path, report: dict, result: dict,
                   service_log: Path | None) -> tuple[dict, Path, Path, Path]:
    json_path = folder / "health.json"
    md_path = folder / "health.md"
    html_path = folder / "health.html"
    result["report_json"] = str(json_path)
    result["report_md"] = str(md_path)
    result["report_html"] = str(html_path)
    result["generated_at_text"] = time.strftime(
        "%Y-%m-%d %H:%M:%S UC", time.gmtime(result.get("generated_at") or time.time()))
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(_health_markdown(result), encoding="utf-8")
    html_path.write_text(_health_html(result), encoding="utf-8")
    _attach_report(folder, report_path, report, result, json_path, md_path, html_path)
    return result, json_path, md_path, html_path


def _pack(folder: Path, result: dict, pack_path, run_id: str,
          service_log: Path | None, profile_data: dict | None = None) -> dict:
    pack = Path(pack_path)
    pack.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mango-health-") as tmp:
        stage = Path(tmp)
        for source, name in ((folder / "health.json", "health.json"),
                             (folder / "health.md", "health.md"),
                             (folder / "health.html", "health.html"),
                             (folder / "report.json", "report.json"),
                             (folder / "dynamic.json", "dynamic.json"),
                             (folder / "bof.json", "bof.json")):
            if source.is_file():
                (stage / name).write_bytes(source.read_bytes())
        if profile_data:
            (stage / "profile.json").write_text(
                json.dumps(profile_data, ensure_ascii=False, indent=2),
                encoding="utf-8")
        if service_log and service_log.is_file():
            (stage / "health-service.log").write_bytes(service_log.read_bytes())
        manifest = observation.build(stage, pack, run_id, bundle_id=pack.stem)
        verified = observation.verify(pack)
    return {"path": str(pack), "run_id": run_id, "bundle_id": pack.stem,
            "files": len(manifest.get("files", [])),
            "verified": bool(verified.get("ok"))}


def run_for_folder(folder, *, profile: str = "auto", binary: str | None = None,
                   rootfs: str | None = None, arch: str | None = None,
                   port: int = 80, host: str = "127.0.0.1",
                   bootstrap_path: str | None = None, timeout: float = 6.0,
                   log_files: list[str] | None = None,
                   service_log: str | None = None, pack: str | None = None,
                   run_id: str | None = None, observation_id: str | None = None,
                   log=print) -> dict:
    folder = Path(folder)
    report_path = folder / "report.json"
    report = {}
    if report_path.is_file():
        report = json.loads(report_path.read_text(encoding="utf-8"))
    binary_value = str(Path(binary).resolve()) if binary else report.get("binary")
    binary_file = (str(Path(binary_value)) if binary_value and Path(binary_value).is_file()
                   else None)
    if not rootfs and binary_file:
        try:
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(Path(binary_file))
            rootfs = str(located) if located else None
        except Exception:                                  # noqa: BLE001
            rootfs = None
    if not rootfs or not Path(rootfs).is_dir():
        raise ValueError("需要 rootfs 才能执行服务档案检查")
    root = Path(rootfs)
    profiles = support_profiles.load_profiles()
    if profile == "auto":
        targets = observation_registry.resolve_targets(
            root, profiles, binary=binary_file)
        if len(targets) > 1 or (
                len(targets) == 1
                and len(targets[0].get("observations") or []) > 1):
            from mango.observation import observation_auto
            return observation_auto.run_for_folder(
                folder, targets=targets, rootfs=str(root), binary=binary_file,
                arch=arch, port=port, host=host, bootstrap_path=bootstrap_path,
                timeout=timeout, log_files=log_files, service_log=service_log,
                pack=pack, run_id=run_id, log=log)
        auto_profile = observation_registry.resolve_profile(
            root, profiles, binary=binary_file)
        if auto_profile:
            profile = auto_profile
    matched, reason = support_profiles.match_profile(
        root, name=profile, binary=binary_file, profiles=profiles)
    if matched is None:
        result = {
            "schema": SCHEMA, "status": "profile-unavailable",
            "service_started": False, "health_ok": False,
            "requested_profile": profile, "profile": {},
            "binary": binary_file, "rootfs": str(root), "arch": arch,
            "runtime": None, "host": host, "port": port,
            "bootstrap_path": bootstrap_path, "timeout": timeout,
            "checks": [], "checks_total": 0, "checks_ok": 0,
            "resource_count": 0, "resource_consistent": 0,
            "resource_mismatch": 0, "log_files": [], "service_log_tail": "",
            "service_log": None, "errors": [reason],
            "generated_at": time.time(), "note": "观察记录不等于漏洞结论。",
        }
        if pack:
            result["pack"] = None
        return _write_outputs(folder, report_path, report, result, None)[0]
    profile_binary = ((matched.get("firmware") or {}).get("binary")
                      or (matched.get("service") or {}).get("binary") or "")
    if binary_file is None:
        candidate = root / str(profile_binary).lstrip("/")
        if not candidate.is_file():
            raise ValueError(f"找不到档案登记的目标程序：{candidate}")
        binary_file = str(candidate)
    actual = _sha256_file(Path(binary_file))
    expected_report = str(report.get("binary_sha256") or "").lower()
    if expected_report and expected_report != actual:
        raise ValueError("二进制哈希与报告不一致")
    expected_profile = str((matched.get("firmware") or {}).get("elf_sha256") or "").lower()
    build_verified = bool(expected_profile) and expected_profile == actual
    arch = arch or matched.get("arch") or dynamic_runner.guess_arch(binary_file)
    runtime = dynamic_runner.find_runtime(arch, rootfs, binary_file)
    if not runtime:
        raise ValueError("没有找到 qemu-user 运行时")
    # 调用方可能已把软链接解析成 busybox；按档案登记的入口再补一次 applet 名。
    declared = (((matched.get("firmware") or {}).get("binary")
                 or (matched.get("service") or {}).get("binary") or ""))
    if declared:
        applet = dynamic_runner._busybox_applet(
            str(root), str(root / str(declared).lstrip("/")))
        if applet:
            runtime = dict(runtime)
            runtime["applet"] = applet
    service = matched.get("service") or {}
    if isinstance(service.get("args"), list) and service["args"]:
        runtime = dict(runtime)
        runtime["args"] = [str(item).replace("{port}", str(port))
                           for item in service["args"]]
    use_bootstrap = (bootstrap_path if bootstrap_path is not None
                     else service.get("bootstrap"))
    prep_changes = []
    if matched.get("prep"):
        try:
            prep_changes = profile_prepare.prepare(root, matched)
        except Exception as exc:                          # noqa: BLE001
            prep_changes = [{"path": "", "action": "error", "source": "prep",
                             "error": f"{type(exc).__name__}: {exc}"}]
    log_rel = list(log_files if log_files is not None else
                   (matched.get("log_files") or []))
    before_logs = dynamic_observe._snapshot_logs(root, log_rel)
    service_log_path = Path(service_log) if service_log else folder / "health-service.log"
    observer = None
    observation_result = None
    if matched.get("auth") and matched.get("collect"):
        observation_def = login_observe.find_login_observation(
            str(matched.get("name") or ""), sha256=actual,
            observation_id=observation_id)
        missing_definition = observation_def is None
        if observation_def is None and not observation_id:
            observation_def = login_observe.fallback_observation(matched)
        if observation_def is not None:
            observer = login_observe.LoginLogObserver(
                root, matched, str(arch or ""), observation_def, timeout=timeout)
            if missing_definition:
                observer.errors.append(
                    "没有找到对应的观察描述，使用档案字段默认值")
    session = None
    started = False
    errors = [f"rootfs 准备（{item.get('source')}）：{item.get('error')}"
              for item in prep_changes
              if item.get("action") == "error" and item.get("error")]
    fetched_checks = []
    try:
        if observer is not None:
            try:
                observer.prepare()
            except Exception as exc:                      # noqa: BLE001
                observer.errors.append(
                    f"观察准备失败：{type(exc).__name__}: {exc}")
        for attempt in range(2):
            session = dynamic_runner.ServiceSession(
                runtime, port=port, host=host, bootstrap_path=use_bootstrap,
                capture_log=service_log_path, log=log)
            started = session.start()
            if started:
                break
            errors.append(session.error or "service did not start")
            session.stop()
            session = None
            if attempt == 0:
                dynamic_runner._kill_guest(runtime.get("exe", ""))
                time.sleep(1.0)
        if started:
            if observer is not None:
                try:
                    observer.login(host, port)
                except Exception as exc:                  # noqa: BLE001
                    errors.append(f"登录/日志观察：{type(exc).__name__}: {exc}")
            for check in matched.get("checks") or []:
                if not isinstance(check, dict):
                    continue
                expected = _expected_file(root, check)
                fetched = _request(session, check, timeout, expected)
                fetched_checks.append(_evaluate_check(root, check, fetched))
                if fetched.get("error"):
                    errors.append(f"{check.get('id') or check.get('path')}: "
                                  f"{fetched['error']}")
    finally:
        try:
            if observer is not None and observation_result is None:
                try:
                    observation_result = observer.finish()
                except Exception as exc:                  # noqa: BLE001
                    observer.errors.append(
                        f"观察收尾失败：{type(exc).__name__}: {exc}")
                    try:
                        observation_result = login_observe.build_observation(
                            matched, observer.observation_def, None,
                            {"source": "", "meta": {}, "classification": {}},
                            errors=observer.errors)
                    except Exception:                     # noqa: BLE001
                        observation_result = None
        finally:
            if session is not None:
                session.stop()
            if observer is not None:
                observer.stop()
    log_changes = dynamic_observe._log_changes(root, log_rel, before_logs)
    service_log_bytes = 0
    service_log_tail = ""
    if service_log_path.is_file():
        service_log_bytes = service_log_path.stat().st_size
        with service_log_path.open("rb") as stream:
            stream.seek(max(0, service_log_bytes - 4000))
            service_log_tail = stream.read().decode("latin-1", "replace")
    checks = fetched_checks
    checks_ok = sum(1 for item in checks if item.get("ok"))
    health_ok = bool(started and checks and checks_ok == len(checks))
    if not started:
        status = "service-not-listening"
    elif health_ok:
        status = "ok"
    else:
        status = "degraded"
    resource_checks = [item for item in checks if item.get("expect_file")]
    resource_consistent = sum(
        1 for item in resource_checks if item.get("resource_outcome") == "resource_ok")
    resource_mismatch = sum(
        1 for item in resource_checks
        if item.get("resource_outcome") in
        ("resource_mismatch", "resource_partial", "resource_missing"))
    profile_meta = _profile_meta(matched, binary_file, actual, build_verified)
    result = {
        "schema": SCHEMA, "status": status, "health_ok": health_ok,
        "service_started": bool(started),
        "binary": binary_file, "binary_sha256": actual, "rootfs": str(root),
        "arch": arch, "runtime": runtime.get("label"), "host": host, "port": port,
        "bootstrap_path": use_bootstrap, "timeout": timeout,
        "profile": profile_meta, "profile_summary": _profile_summary(matched),
        "checks": checks, "checks_total": len(checks), "checks_ok": checks_ok,
        "resource_count": len(resource_checks),
        "resource_consistent": resource_consistent,
        "resource_mismatch": resource_mismatch,
        "prep": prep_changes,
        "observation": observation_result,
        "observation_ok": (bool((observation_result or {}).get("observation_ok"))
                           if observer is not None else None),
        "log_files": log_changes, "service_log": str(service_log_path),
        "service_log_size": service_log_bytes, "service_log_tail": service_log_tail,
        "errors": errors, "generated_at": time.time(),
        "note": "观察记录不等于漏洞结论；检查失败不等于安全，也不等于漏洞。",
    }
    result, json_path, md_path, html_path = _write_outputs(
        folder, report_path, report, result, service_log_path)
    if pack:
        rid = run_id or report.get("run_id") or folder.name
        profile_data = {key: value for key, value in matched.items()
                        if not str(key).startswith("_")}
        result["pack"] = _pack(folder, result, pack, rid, service_log_path,
                               profile_data=profile_data)
    try:
        from mango.dynamic import dynamic_report
        generated = dynamic_report.generate(folder)
        result["dynamic_report"] = generated.get("report_html")
    except Exception as exc:                              # noqa: BLE001
        result["dynamic_report_error"] = f"{type(exc).__name__}: {exc}"
    return result

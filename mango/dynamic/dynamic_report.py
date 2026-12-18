"""One-page dynamic report for a Study run.

The page is derived from the existing dynamic artifacts (health, dynamic,
BOF, BOF offset and planner).  It summarizes them and links to the detailed
files; it does not re-run anything or change any verdict.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "mango-dynamic-report/1"
HEALTH_SET_SCHEMA = "mango-profile-health-set/1"


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _esc(value) -> str:
    if value is None or value == "":
        return "—"
    return html.escape(str(value))


def _link(name: str) -> str:
    return (f'<a href="{html.escape(name, quote=True)}">'
            f'{html.escape(name)}</a>')


def _load(folder: Path) -> dict:
    report = _read_json(folder / "report.json")
    health = _read_json(folder / "health.json")
    if not health and isinstance(report.get("health"), dict):
        health = report["health"]
    dynamic = _read_json(folder / "dynamic.json")
    bof = _read_json(folder / "bof.json")
    bof_offset = _read_json(folder / "bof-offset.json")
    planner = _read_json(folder / "planner.json")
    reachability = _read_json(folder / "reachability.json")
    poc_assist = _read_json(folder / "poc-assist.json")
    return {
        "report": report, "health": health, "dynamic": dynamic,
        "bof": bof, "bof-offset": bof_offset, "planner": planner,
        "reachability": reachability, "poc-assist": poc_assist,
    }


def _target(state: dict) -> dict:
    health = state["health"] or {}
    profile = health.get("profile") if isinstance(health.get("profile"), dict) else {}
    profiles = health.get("profiles") if isinstance(health.get("profiles"), list) else []
    if not profile and profiles:
        profile = profiles[0] if isinstance(profiles[0], dict) else {}
    profile_summary = (health.get("profile_summary")
                       if isinstance(health.get("profile_summary"), dict) else {})
    report = state["report"] or {}
    measurements = (state["dynamic"].get("measurements")
                    if isinstance(state["dynamic"].get("measurements"), dict) else {})
    profile_name = profile.get("name") or profile_summary.get("name") or ""
    if health.get("schema") == HEALTH_SET_SCHEMA:
        profile_name = "、".join(
            str(item.get("name") or "") for item in profiles
            if isinstance(item, dict) and item.get("name"))
    return {
        "model": (profile.get("model") or profile_summary.get("model")
                  or report.get("function") or ""),
        "profile": profile_name,
        "binary": (health.get("binary") or report.get("binary")
                   or measurements.get("binary") or state["bof"].get("binary") or ""),
        "binary_sha256": (health.get("binary_sha256")
                          or report.get("binary_sha256")
                          or state["dynamic"].get("binary_sha256")
                          or measurements.get("binary_sha256") or ""),
        "arch": health.get("arch") or measurements.get("arch") or "",
    }


def _status_cards(state: dict) -> list[tuple[str, str, str]]:
    health = state["health"]
    dynamic = state["dynamic"]
    cards = []
    if health:
        cards.append((
            "服务健康",
            "通过" if health.get("health_ok") else "未通过",
            "pass" if health.get("health_ok") else "fail"))
        cards.append((
            "资源一致性",
            f"{health.get('resource_consistent', 0)}/{health.get('resource_count', 0)}",
            ""))
        if health.get("observation") is not None:
            cards.append((
                "登录/日志观察",
                "完整" if health.get("observation_ok") else "未完成",
                "pass" if health.get("observation_ok") else "fail"))
        if health.get("schema") == HEALTH_SET_SCHEMA:
            cards.append((
                "登记观察项", f"{len(health.get('observations') or [])} 项", ""))
    else:
        cards.append(("服务健康", "未执行", ""))
    if dynamic:
        counts = dynamic.get("counts") or {}
        cards.append((
            "动态验证",
            f"崩溃 {counts.get('crash', 0)} / 无崩溃 {counts.get('no-crash', 0)}",
            ""))
    else:
        cards.append(("动态验证", "未执行", ""))
    if state["bof"]:
        cards.append(("BOF 阈值", f"{len(state['bof'].get('results') or [])} 条", ""))
    if state["bof-offset"]:
        cards.append(("BOF 精确偏移",
                      f"{len(state['bof-offset'].get('results') or [])} 条", ""))
    if state["planner"]:
        cards.append(("确定性 planner",
                      f"{len(state['planner'].get('steps') or [])} 步", ""))
    return cards


def _health_section(state: dict) -> str:
    health = state["health"]
    if not health:
        return "<h2>服务健康与观察</h2><p>尚未执行支持档案观察。</p>"
    if health.get("schema") == HEALTH_SET_SCHEMA:
        return _health_set_section(state, health)
    profile = health.get("profile") or {}
    profile_summary = health.get("profile_summary") or {}
    rows = [
        ("服务档案", profile.get("display") or profile.get("name")
         or profile_summary.get("display") or "—"),
        ("健康状态", f"{health.get('status')}（health_ok={health.get('health_ok')}）"),
        ("服务启动", health.get("service_started")),
        ("检查", f"{health.get('checks_ok')}/{health.get('checks_total')} 通过"),
        ("资源一致", f"{health.get('resource_consistent')}/"
                     f"{health.get('resource_count')}"),
        ("运行时", f"{health.get('runtime') or '—'} / {health.get('arch') or '—'}"),
    ]
    observation = health.get("observation")
    if isinstance(observation, dict):
        result = observation.get("result") or {}
        operation = observation.get("operation") or {}
        log = observation.get("log") or {}
        channel = log.get("channel") or {}
        rows += [
            ("登录/日志观察", f"{observation.get('title') or ''} "
                              f"（observation_ok={health.get('observation_ok')}）"),
            ("观察结论", f"{result.get('kind') or '—'} — "
                         f"{result.get('text') or ''}"),
            ("操作", f"{operation.get('method') or 'GET'} "
                     f"{operation.get('path') or ''} → HTTP "
                     f"{operation.get('status')} / {operation.get('bytes')} 字节；"
                     f"authenticated={operation.get('authenticated')}"),
            ("日志", f"{log.get('source') or '—'}：{log.get('bytes')} 字节，"
                     f"{log.get('lines')} 行，应用行 {log.get('app_lines')}；"
                     f"通道自检 {channel.get('ok')}"),
        ]
    link = "health.html" if (state.get("_folder", Path(".")) / "health.html").exists() else ""
    html_link = f'<p>详细健康页：{_link(link)}</p>' if link else ""
    body = "".join(f"<tr><th>{_esc(key)}</th><td>{_esc(value)}</td></tr>"
                   for key, value in rows)
    return ("<h2>服务健康与观察</h2>"
            f"<table>{body}</table>{html_link}")


def _health_set_section(state: dict, health: dict) -> str:
    rows = []
    for item in health.get("observations") or []:
        href = item.get("report_html") or ""
        link = _link(href) if href else "—"
        rows.append(
            "<tr>"
            f"<td>{_esc(item.get('title') or item.get('id'))}</td>"
            f"<td>{_esc(item.get('kind'))}</td>"
            f"<td>{_esc(item.get('profile'))}</td>"
            f"<td>{_esc(item.get('status'))}</td>"
            f"<td>{_esc(item.get('observation_ok'))}</td>"
            f"<td>{_esc(item.get('result_kind'))}</td>"
            f"<td>{link}</td></tr>")
    table = ("<table><tr><th>观察</th><th>类型</th><th>档案</th><th>健康</th>"
             "<th>观察完整</th><th>结果</th><th>子报告</th></tr>"
             + "".join(rows) + "</table>") if rows else "<p>没有登记观察项。</p>"
    errors = ""
    if health.get("errors"):
        errors = ("<h3>错误</h3><ul>" + "".join(
            f"<li>{_esc(item)}</li>" for item in health["errors"]) + "</ul>")
    profile_names = "、".join(
        str(item.get("name") or "") for item in health.get("profiles") or []
        if isinstance(item, dict))
    return (
        "<h2>服务健康与观察</h2>"
        f"<p>服务档案：{_esc(profile_names)}；"
        f"检查 {_esc(health.get('checks_ok'))}/{_esc(health.get('checks_total'))} 通过；"
        f"资源一致 {_esc(health.get('resource_consistent'))}/"
        f"{_esc(health.get('resource_count'))}；health_ok={_esc(health.get('health_ok'))}；"
        f"observation_ok={_esc(health.get('observation_ok'))}。</p>"
        f"{table}{errors}<p>汇总页：{_link('health.html')}；"
        "每条观察的日志证据与操作详情见对应子报告。</p>")


def _dynamic_section(state: dict) -> str:
    dynamic = state["dynamic"]
    if not dynamic:
        return "<h2>动态验证</h2><p>尚未执行动态验证（没有 dynamic.json）。</p>"
    counts = dynamic.get("counts") or {}
    verdicts = dynamic.get("verdicts") or {}
    head = (f"<p>链 {_esc(dynamic.get('chains'))}，正例 {_esc(dynamic.get('positive'))}；"
            f"崩溃 {_esc(counts.get('crash'))}、无崩溃 {_esc(counts.get('no-crash'))}、"
            f"未运行 {_esc(counts.get('not-run'))}、环境异常 "
            f"{_esc(counts.get('env-broken'))}。</p>")
    rows = []
    for item in dynamic.get("results") or []:
        rows.append(
            "<tr>"
            f"<td>{_esc(item.get('function'))}</td>"
            f"<td class='mono'>{_esc(item.get('endpoint'))}</td>"
            f"<td>{_esc(item.get('sink'))} · {_esc(item.get('source_param'))}</td>"
            f"<td>{_esc(item.get('verdict'))}</td></tr>")
    table = ""
    if rows:
        table = ("<table><tr><th>函数</th><th>端点</th><th>汇 / 参数</th>"
                 "<th>结果</th></tr>" + "".join(rows) + "</table>")
    else:
        table = "<p>没有逐链动态验证结果。</p>"
    links = []
    folder = state.get("_folder", Path("."))
    for name in ("dynamic.md", "dynamic.json"):
        if (folder / name).is_file():
            links.append(_link(name))
    link_html = f"<p>详细记录：{' · '.join(links)}</p>" if links else ""
    note = f"<p class='note'>{_esc(dynamic.get('note'))}</p>" if dynamic.get("note") else ""
    return f"<h2>动态验证</h2>{head}{table}{note}{link_html}"


def _bof_section(state: dict) -> str:
    bof = state["bof"]
    offset = state["bof-offset"]
    if not bof and not offset:
        return "<h2>BOF 阈值与精确偏移</h2><p>尚未执行 BOF 检查。</p>"
    parts = ["<h2>BOF 阈值与精确偏移</h2>"]
    if bof:
        rows = []
        for item in bof.get("results") or []:
            result = item.get("result") or {}
            if isinstance(result, dict):
                threshold = result.get("threshold")
                between = result.get("between")
                ok = result.get("ok")
            else:
                threshold = between = ok = None
            rows.append(
                "<tr>"
                f"<td>{_esc(item.get('function'))}</td>"
                f"<td>{_esc(item.get('sink'))} · {_esc(item.get('source_param'))}</td>"
                f"<td>{_esc(ok)} / 阈值 {_esc(threshold)} / 区间 "
                f"{_esc(between)}</td></tr>")
        parts.append("<h3>阈值</h3><table><tr><th>函数</th><th>汇 / 参数</th>"
                     "<th>结果</th></tr>" + "".join(rows) + "</table>")
    if offset:
        rows = []
        for item in offset.get("results") or []:
            rows.append(
                "<tr>"
                f"<td>{_esc(item.get('function'))}</td>"
                f"<td>{_esc(item.get('sink'))} · {_esc(item.get('source_param'))}</td>"
                f"<td>{_esc(item.get('verdict'))}</td>"
                f"<td>{_esc(item.get('error'))}</td></tr>")
        parts.append("<h3>精确偏移</h3><table><tr><th>函数</th><th>汇 / 参数</th>"
                     "<th>结论</th><th>错误</th></tr>" + "".join(rows) + "</table>")
    links = []
    folder = state.get("_folder", Path("."))
    for name in ("bof.md", "bof-offset.md", "bof.json", "bof-offset.json"):
        if (folder / name).is_file():
            links.append(_link(name))
    if links:
        parts.append(f"<p>详细记录：{' · '.join(links)}</p>")
    return "".join(parts)


def _planner_section(state: dict) -> str:
    planner = state["planner"]
    if not planner:
        return "<h2>确定性 planner</h2><p>尚未运行确定性 planner。</p>"
    rows = []
    for step in planner.get("steps") or []:
        rows.append(
            "<tr>"
            f"<td>{_esc(step.get('step'))}</td>"
            f"<td>{_esc(step.get('tool'))}</td>"
            f"<td>{_esc(step.get('why'))}</td>"
            f"<td>{'是' if step.get('ok') else '否'}</td>"
            f"<td>{_esc(step.get('error'))}</td></tr>")
    table = ("<table><tr><th>步骤</th><th>工具</th><th>原因</th><th>成功</th>"
             "<th>错误</th></tr>" + "".join(rows) + "</table>") if rows else ""
    links = []
    folder = state.get("_folder", Path("."))
    for name in ("planner.md", "planner.json"):
        if (folder / name).is_file():
            links.append(_link(name))
    return ("<h2>确定性 planner</h2>"
            f"<p>停止原因：{_esc(planner.get('stop_reason'))}</p>{table}"
            + (f"<p>详细记录：{' · '.join(links)}</p>" if links else "")
            + (f"<p class='note'>{_esc(planner.get('note'))}</p>"
               if planner.get("note") else ""))


def _mark(value) -> str:
    if value is True:
        return "是"
    if value is False:
        return "否"
    return "—"


def _reachability_section(state: dict) -> str:
    reachable = state.get("reachability") or {}
    if not reachable:
        return ""
    counts = reachable.get("counts") or {}
    rows = []
    for item in reachable.get("chains") or []:
        summary = item.get("summary") or {}
        rows.append(
            "<tr>"
            f"<td>{_esc(item.get('function'))}</td>"
            f"<td>{_esc(item.get('verdict'))}</td>"
            f"<td>{_mark(summary.get('handler_reached'))}</td>"
            f"<td>{_mark(summary.get('source_reached'))}</td>"
            f"<td>{_mark(summary.get('sink_wrapper_reached'))}</td>"
            f"<td>{_esc(summary.get('status'))}</td></tr>")
    table = ("<table><tr><th>函数</th><th>原判定</th><th>handler 到达</th>"
             "<th>source 到达</th><th>sink wrapper 到达</th><th>状态</th></tr>"
             + "".join(rows) + "</table>") if rows else ""
    return (
        "<h2>请求可达性（gdb 断点）</h2>"
        "<p>"
        f"检查 {_esc(counts.get('chains_checked'))} 条链 / "
        f"{_esc(counts.get('rows_checked'))} 个请求；"
        f"handler 到达 {_esc(counts.get('handler_reached_chains'))} 条、"
        f"未到达 {_esc(counts.get('handler_not_reached_chains'))} 条、"
        f"未确认 {_esc(counts.get('handler_unknown_chains'))} 条。</p>"
        f"{table}<p class='note'>可达性只表示请求执行到了断点地址，"
        "不证明输入污点进入 sink；sink wrapper 地址只是静态提示，"
        "未命中也不能反推 sink 未执行。不改变原有动态判定。</p>")


def _poc_assist_section(state: dict) -> str:
    assist = state.get("poc-assist") or {}
    if not assist:
        return ""
    counts = assist.get("counts") or {}
    rows = []
    for item in assist.get("chains") or []:
        candidates = item.get("candidates") or []
        verified = sum(1 for candidate in candidates
                       if isinstance(candidate.get("verification"), dict))
        positive = sum(
            1 for candidate in candidates
            if (candidate.get("verification") or {}).get("status")
            in ("crash", "exec-confirmed"))
        rows.append(
            "<tr>"
            f"<td>{_esc(item.get('function'))}</td>"
            f"<td>{_esc(item.get('verdict'))}</td>"
            f"<td>{len(candidates)}</td><td>{verified}</td>"
            f"<td>{positive}</td>"
            f"<td>{_esc(item.get('model_error'))}</td></tr>")
    table = ("<table><tr><th>函数</th><th>原判定</th><th>候选</th>"
             "<th>已验证</th><th>阳性</th><th>模型错误</th></tr>"
             + "".join(rows) + "</table>") if rows else ""
    folder = state.get("_folder", Path("."))
    links = [_link(name) for name in ("poc-assist.md", "poc-assist.json")
             if (folder / name).is_file()]
    return (
        "<h2>LLM PoC 候选（可选）</h2>"
        f"<p>候选 {_esc(counts.get('candidates_valid'))} 条，"
        f"已验证 {_esc(counts.get('candidates_verified'))} 条，"
        f"阳性 {_esc(counts.get('candidates_positive'))} 条。</p>"
        f"{table}<p class='note'>模型只提出候选值；未验证的候选不是漏洞证据。"
        "验证结果不改写 dynamic.json 的链级判定。"
        + (f" 详细记录：{' · '.join(links)}" if links else "")
        + "</p>")


def _html(state: dict, target: dict) -> str:
    cards = "".join(
        f"<div class='card'><b>{_esc(title)}</b><br>"
        f"<span class='badge {css}'>{_esc(value)}</span></div>"
        for title, value, css in _status_cards(state))
    styles = """
    body{margin:0;background:#f6f8fb;color:#172033;font:14px/1.65 -apple-system,"Segoe UI",system-ui,sans-serif}
    .wrap{max-width:1080px;margin:0 auto;padding:26px 22px 64px}h1{font-size:22px;margin:0 0 4px}
    h2{font-size:16px;margin:24px 0 8px} h3{font-size:14px;margin:16px 0 6px}
    .sub{color:#667085;font-size:13px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin:16px 0}
    .card{background:#fff;border:1px solid #e4e7ec;border-radius:8px;padding:10px 12px}
    .badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;background:#eef4ff;color:#175cd3}
    .badge.pass{background:#ecfdf3;color:#067647}.badge.fail{background:#fff1f0;color:#b42318}
    table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e4e7ec;margin:8px 0}
    th{background:#f9fafb;text-align:left;padding:8px 10px;font-size:12px;color:#475467;border-bottom:1px solid #e4e7ec}
    td,table th:first-child{padding:8px 10px;border-bottom:1px solid #f2f4f7;vertical-align:top;font-size:13px}
    table tr th:first-child{font-weight:600;width:18%;white-space:nowrap}
    .mono{font-family:Consolas,monospace}.note{background:#eff8ff;border-left:3px solid #2e90fa;padding:10px 14px;color:#175cd3;font-size:13px}
    a{color:#175cd3}
    """
    identity = "".join(
        f"<tr><th>{_esc(key)}</th><td class='mono'>{_esc(value)}</td></tr>"
        for key, value in (
            ("模型", target.get("model")),
            ("档案", target.get("profile")),
            ("目标程序", target.get("binary")),
            ("程序 SHA-256", target.get("binary_sha256")),
            ("架构", target.get("arch")),
        ))
    return (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        '<title>Mango 动态报告</title>'
        f'<style>{styles}</style></head><body><div class="wrap">'
        '<h1>Mango 动态报告</h1>'
        f'<div class="sub">服务健康、登录/日志观察、动态验证、BOF 与 planner 动态结果汇总</div>'
        f'<div class="grid">{cards}</div>'
        f'<h2>目标</h2><table>{identity}</table>'
        f'{_health_section(state)}{_dynamic_section(state)}'
        f'{_reachability_section(state)}{_poc_assist_section(state)}'
        f'{_bof_section(state)}{_planner_section(state)}'
        '<h2>边界</h2><p class="note">本页只汇总已经产生的动态产物；'
        '连接失败、没有崩溃或日志未出现事件都不等于安全。'
        '完整载荷、响应和证据见对应详细文件。</p>'
        '</div></body></html>'
    )


def generate(folder, out=None) -> dict:
    folder = Path(folder)
    state = _load(folder)
    state["_folder"] = folder
    target = _target(state)
    html_text = _html(state, target)
    out_path = Path(out) if out else folder / "dynamic-report.html"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_text, encoding="utf-8")
    summary = {
        "schema": SCHEMA, "generated_at": datetime.now(timezone.utc).isoformat(),
        "report_html": str(out_path),
        "target": target,
        "present": {
            "health": bool(state["health"]), "dynamic": bool(state["dynamic"]),
            "bof": bool(state["bof"]), "bof_offset": bool(state["bof-offset"]),
            "planner": bool(state["planner"]),
            "reachability": bool(state["reachability"]),
            "poc_assist": bool(state["poc-assist"]),
        },
        "status": "generated",
    }
    json_path = out_path.with_suffix(".json")
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    summary["report_json"] = str(json_path)
    return summary

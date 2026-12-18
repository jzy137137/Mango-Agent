"""Run every registered observation that matches one build.

One profile-health run is one service start and one observation.  When a
build has several registered observations, each gets its own subfolder and
the parent writes a small index.  The parent index is deliberately a set
schema: it must not be mistaken for a single profile health result.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
from pathlib import Path

from mango.observation import observation

SCHEMA = "mango-profile-health-set/1"


def _token(observation_def: dict, index: int, used: set) -> str:
    raw = str(observation_def.get("id") or f"observation-{index + 1}")
    token = re.sub(r"[^A-Za-z0-9_.-]+", "-", raw).strip(".-") or f"observation-{index + 1}"
    base = token
    suffix = 2
    while token in used:
        token = f"{base}-{suffix}"
        suffix += 1
    used.add(token)
    return token


def _summary(observation_def: dict, profile_name: str, sub: dict,
             folder: Path) -> dict:
    result = sub.get("observation") or {}
    outcome = result.get("result") if isinstance(result, dict) else {}
    outcome = outcome if isinstance(outcome, dict) else {}
    report_paths = {}
    for key in ("report_json", "report_md", "report_html"):
        value = sub.get(key)
        if value:
            try:
                report_paths[key] = Path(value).relative_to(folder).as_posix()
            except ValueError:
                report_paths[key] = str(value)
    kind = ((observation_def.get("operation") or {}).get("kind")
            or observation_def.get("kind") or "resource")
    return {
        "id": observation_def.get("id") or "",
        "title": observation_def.get("title") or "",
        "kind": kind,
        "profile": profile_name,
        "status": sub.get("status") or "error",
        "health_ok": bool(sub.get("health_ok")),
        "observation_ok": sub.get("observation_ok"),
        "result_kind": outcome.get("kind") or "",
        "result_text": outcome.get("text") or "",
        "report_json": report_paths.get("report_json") or "",
        "report_md": report_paths.get("report_md") or "",
        "report_html": report_paths.get("report_html") or "",
    }


def _index_markdown(result: dict) -> str:
    lines = [
        "# Mango 多观察项汇总", "",
        f"- 记录类型：`{result.get('schema')}`",
        f"- 目标程序：`{result.get('binary') or ''}`",
        f"- 程序 SHA-256：`{result.get('binary_sha256') or ''}`",
        f"- 服务档案：{', '.join(p.get('name') or '' for p in result.get('profiles') or [])}",
        f"- 检查：{result.get('checks_ok')}/{result.get('checks_total')} 通过；"
        f"资源一致 {result.get('resource_consistent')}/{result.get('resource_count')}",
        f"- 总体观察：health_ok={result.get('health_ok')}，"
        f"observation_ok={result.get('observation_ok')}",
        "", "## 观察项", "",
    ]
    for item in result.get("observations") or []:
        lines += [
            f"### {item.get('title') or item.get('id')}", "",
            f"- id：`{item.get('id')}`；类型：`{item.get('kind')}`；"
            f"档案：`{item.get('profile')}`",
            f"- 健康状态：`{item.get('status')}`；观察完整："
            f"`{item.get('observation_ok')}`；结果：`{item.get('result_kind')}`",
            f"- 详情：[{item.get('report_html') or '未生成'}]({item.get('report_html') or ''})",
            "",
        ]
    if result.get("errors"):
        lines += ["## 错误", ""] + [f"- {item}" for item in result["errors"]]
    lines += ["", "每个观察项单独启动服务、单独判定；请按各子报告核对证据。", ""]
    return "\n".join(lines)


def _index_html(result: dict) -> str:
    import html

    esc = html.escape
    rows = []
    for item in result.get("observations") or []:
        href = item.get("report_html") or ""
        detail = (f'<a href="{esc(href, quote=True)}">{esc(href)}</a>'
                  if href else "—")
        rows.append(
            "<tr>"
            f"<td>{esc(str(item.get('title') or item.get('id') or ''))}</td>"
            f"<td>{esc(str(item.get('kind') or ''))}</td>"
            f"<td>{esc(str(item.get('profile') or ''))}</td>"
            f"<td>{esc(str(item.get('status') or ''))}</td>"
            f"<td>{esc(str(item.get('observation_ok')))}</td>"
            f"<td>{esc(str(item.get('result_kind') or ''))}</td>"
            f"<td>{detail}</td></tr>")
    errors = ""
    if result.get("errors"):
        errors = ("<h2>错误</h2><ul>" + "".join(
            f"<li>{esc(str(item))}</li>" for item in result["errors"]) + "</ul>")
    style = """
    body{margin:0;background:#f6f8fb;color:#172033;font:14px/1.65 -apple-system,"Segoe UI",system-ui,sans-serif}
    .wrap{max-width:1080px;margin:0 auto;padding:26px 22px 64px}h1{font-size:22px;margin:0 0 4px}
    h2{font-size:16px;margin:24px 0 8px}.sub{color:#667085;font-size:13px}
    table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e4e7ec}
    th{background:#f9fafb;text-align:left;padding:8px 10px;font-size:12px;color:#475467;border-bottom:1px solid #e4e7ec}
    td{padding:8px 10px;border-bottom:1px solid #f2f4f7;font-size:13px;vertical-align:top}
    .mono{font-family:Consolas,monospace}.note{background:#eff8ff;border-left:3px solid #2e90fa;padding:10px 14px;color:#175cd3;font-size:13px}
    """
    return (
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        '<title>Mango 多观察项汇总</title>'
        f'<style>{style}</style></head><body><div class="wrap">'
        '<h1>Mango 多观察项汇总</h1>'
        '<div class="sub">每个登记观察项单独启动服务、单独判定；详见各子报告。</div>'
        '<table style="margin-top:16px"><tr><th>观察</th><th>类型</th><th>档案</th>'
        '<th>健康状态</th><th>观察完整</th><th>结果</th><th>子报告</th></tr>'
        + "".join(rows) + '</table>'
        f'<p class="note">目标：{esc(str(result.get("binary") or ""))}；'
        f'程序 SHA-256：<span class="mono">{esc(str(result.get("binary_sha256") or ""))}</span>；'
        f'检查 {result.get("checks_ok")}/{result.get("checks_total")} 通过；'
        f'资源一致 {result.get("resource_consistent")}/{result.get("resource_count")}；'
        f'observation_ok={result.get("observation_ok")}</p>'
        f'{errors}</div></body></html>'
    )


def _attach_report(folder: Path, result: dict) -> None:
    path = folder / "report.json"
    if not path.is_file():
        return
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    report["health"] = {
        "schema": SCHEMA, "status": result.get("status"),
        "health_ok": result.get("health_ok"),
        "checks_total": result.get("checks_total"),
        "checks_ok": result.get("checks_ok"),
        "resource_count": result.get("resource_count"),
        "resource_consistent": result.get("resource_consistent"),
        "observation_ok": result.get("observation_ok"),
        "observations": result.get("observations"),
        "profiles": result.get("profiles"),
        "report_json": result.get("report_json"),
        "report_md": result.get("report_md"),
        "report_html": result.get("report_html"),
    }
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                    encoding="utf-8")


def _pack(folder: Path, result: dict, pack_path, run_id: str) -> dict:
    pack = Path(pack_path)
    pack.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mango-health-set-") as tmp:
        stage = Path(tmp)
        for name in ("health.json", "health.md", "health.html", "report.json",
                     "dynamic.json", "bof.json"):
            source = folder / name
            if source.is_file():
                (stage / name).write_bytes(source.read_bytes())
        for item in result.get("observations") or []:
            for name in ("report_json", "report_md", "report_html"):
                source = item.get(name)
                if not source:
                    continue
                relative = Path(source)
                path = relative if relative.is_absolute() else folder / relative
                if path.is_file():
                    target = stage / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())
        manifest = observation.build(
            stage, pack, run_id, bundle_id=pack.stem)
        verified = observation.verify(pack)
    return {"path": str(pack), "run_id": run_id, "bundle_id": pack.stem,
            "files": len(manifest.get("files", [])),
            "verified": bool(verified.get("ok"))}


def run_for_folder(folder, *, targets: list[dict], rootfs: str,
                   binary: str | None = None, arch: str | None = None,
                   port: int = 80, host: str = "127.0.0.1",
                   bootstrap_path: str | None = None, timeout: float = 6.0,
                   log_files: list[str] | None = None,
                   service_log: str | None = None, pack: str | None = None,
                   run_id: str | None = None, log=print) -> dict:
    """Run each registered observation in its own subfolder and index them."""
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError("Study 运行目录不存在")
    from mango.observation.profile_health import run_for_folder as run_profile

    used: set = set()
    subresults: list[dict] = []
    observations_summary: list[dict] = []
    errors: list[str] = []
    index = 0
    for target in targets:
        profile_name = str(target.get("profile") or "")
        for observation_def in target.get("observations") or []:
            token = _token(observation_def, index, used)
            index += 1
            subfolder = folder / "observations" / token
            subfolder.mkdir(parents=True, exist_ok=True)
            obs_id = str(observation_def.get("id") or "")
            try:
                sub = run_profile(
                    subfolder, profile=profile_name, observation_id=obs_id,
                    rootfs=str(rootfs), binary=binary, arch=arch, port=port,
                    host=host, bootstrap_path=bootstrap_path, timeout=timeout,
                    log_files=log_files, service_log=None, pack=None,
                    run_id=None, log=log)
            except Exception as exc:                          # noqa: BLE001
                message = f"{type(exc).__name__}: {exc}"
                errors.append(f"{obs_id or profile_name}: {message}")
                sub = {
                    "schema": "mango-profile-health/1", "status": "error",
                    "health_ok": False, "service_started": False,
                    "profile": {"name": profile_name}, "profile_summary": {},
                    "checks": [], "checks_total": 0, "checks_ok": 0,
                    "resource_count": 0, "resource_consistent": 0,
                    "resource_mismatch": 0, "observation": None,
                    "observation_ok": None, "errors": [message],
                }
                (subfolder / "health.json").write_text(
                    json.dumps(sub, ensure_ascii=False, indent=2),
                    encoding="utf-8")
            subresults.append(sub)
            summary = _summary(observation_def, profile_name, sub, folder)
            observations_summary.append(summary)
            for message in sub.get("errors") or []:
                if not str(message).startswith(f"{obs_id}:"):
                    errors.append(f"{obs_id or profile_name}: {message}")

    first = next((item for item in subresults if item.get("binary")), {})
    profiles = []
    seen_profiles = set()
    for item in subresults:
        meta = item.get("profile") or {}
        name = str(meta.get("name") or "")
        if name and name not in seen_profiles:
            seen_profiles.add(name)
            profiles.append(dict(meta))
    health_ok = bool(subresults) and all(bool(item.get("health_ok"))
                                         for item in subresults)
    obs_values = [item.get("observation_ok") for item in subresults
                  if item.get("observation_ok") is not None]
    result = {
        "schema": SCHEMA, "status": "ok" if health_ok else "degraded",
        "health_ok": health_ok, "service_started": bool(subresults) and all(
            bool(item.get("service_started")) for item in subresults),
        "binary": first.get("binary") or binary or "",
        "binary_sha256": first.get("binary_sha256") or "",
        "rootfs": str(rootfs), "arch": first.get("arch") or arch or "",
        "runtime": first.get("runtime") or "", "host": host, "port": port,
        "bootstrap_path": bootstrap_path, "timeout": timeout,
        "profiles": profiles,
        "checks_total": sum(int(item.get("checks_total") or 0)
                            for item in subresults),
        "checks_ok": sum(int(item.get("checks_ok") or 0) for item in subresults),
        "resource_count": sum(int(item.get("resource_count") or 0)
                              for item in subresults),
        "resource_consistent": sum(int(item.get("resource_consistent") or 0)
                                   for item in subresults),
        "resource_mismatch": sum(int(item.get("resource_mismatch") or 0)
                                 for item in subresults),
        "observation_ok": all(obs_values) if obs_values else None,
        "observations": observations_summary,
        "results": subresults,
        "errors": errors, "generated_at": time.time(),
        "generated_at_text": time.strftime(
            "%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "note": "每条观察单独启动服务并单独判定；汇总不合并结论，也不改变静态判定。",
    }
    json_path = folder / "health.json"
    md_path = folder / "health.md"
    html_path = folder / "health.html"
    result["report_json"] = str(json_path)
    result["report_md"] = str(md_path)
    result["report_html"] = str(html_path)
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    md_path.write_text(_index_markdown(result), encoding="utf-8")
    html_path.write_text(_index_html(result), encoding="utf-8")
    _attach_report(folder, result)
    if pack:
        result["pack"] = _pack(folder, result, pack,
                               run_id or folder.name)
    try:
        from mango.dynamic import dynamic_report
        generated = dynamic_report.generate(folder)
        result["dynamic_report"] = generated.get("report_html")
    except Exception as exc:                              # noqa: BLE001
        result["dynamic_report_error"] = f"{type(exc).__name__}: {exc}"
    return result

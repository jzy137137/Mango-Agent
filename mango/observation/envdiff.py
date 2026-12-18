"""Compare two Mango dynamic-observation runs.

The comparison answers three questions: is the input the same build, were the
service/profile/environment conditions the same, and did the observations
agree.  A matching build and preparation can be used as a reproducible
baseline; differing conditions are kept visible instead of being collapsed
into a single "same/different" flag.
"""
from __future__ import annotations

import json
from pathlib import Path

SCHEMA = "mango-env-diff/1"
UNRECORDED = "当时未记录"

STATUS_TEXT = {
    "same_verified": "相同已核对条件：可以作为可复现的基线。",
    "conditions_differ": "已知条件不同：可以并列观察，但不能把差异归因到单一变量。",
    "unknown_conditions": "关键条件缺失：只能各自查看记录，不能并排归因。",
}


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


def _load_health(path) -> tuple[dict, str]:
    source = Path(path)
    if source.is_file():
        data = _read_json(source)
        if isinstance(data.get("checks"), list) and isinstance(data.get("profile"), dict):
            return data, str(source)
        health = data.get("health") if isinstance(data, dict) else None
        if isinstance(health, dict):
            return health, str(source)
        return {}, str(source)
    if source.is_dir():
        for name in ("health.json", "report.json"):
            candidate = source / name
            if candidate.is_file():
                data, found = _load_health(candidate)
                if data:
                    return data, found
    return {}, ""


def _prep_map(health: dict) -> dict[str, str]:
    out = {}
    for item in health.get("prep") or []:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "")
        action = str(item.get("action") or "")
        details = [action]
        if item.get("mode"):
            details.append(f"mode={item['mode']}")
        if item.get("replaced_file"):
            details.append("replaced_file=True")
        if item.get("error"):
            details.append(f"error={item['error']}")
        out[path] = "；".join(details)
    return out


def _side(path) -> dict:
    source = Path(path)
    health, result_file = _load_health(source)
    profile = health.get("profile") if isinstance(health, dict) else {}
    if not isinstance(profile, dict):
        profile = {}
    observation = health.get("observation") if isinstance(health, dict) else None
    if not isinstance(observation, dict):
        observation = {}
    result = observation.get("result") if isinstance(observation.get("result"), dict) else {}
    operation = (observation.get("operation")
                 if isinstance(observation.get("operation"), dict) else {})
    log = observation.get("log") if isinstance(observation.get("log"), dict) else {}
    channel = log.get("channel") if isinstance(log.get("channel"), dict) else {}
    has_health = bool(health)
    return {
        "dir": str(source),
        "result_file": result_file,
        "has_health": has_health,
        "program_sha256": str(
            health.get("binary_sha256") or profile.get("program_sha256")
            or health.get("program_sha256") or "").lower(),
        "profile": profile.get("name") or UNRECORDED,
        "profile_version": profile.get("version") or UNRECORDED,
        "profile_digest": profile.get("profile_digest") or "",
        "build_verified": profile.get("build_verified"),
        "runtime": health.get("runtime") or profile.get("runtime") or "",
        "arch": health.get("arch") or profile.get("arch") or "",
        "host": health.get("host") or "",
        "port": health.get("port") or "",
        "status": health.get("status") or "not_recorded",
        "health_ok": health.get("health_ok"),
        "service_started": health.get("service_started"),
        "checks_total": health.get("checks_total"),
        "checks_ok": health.get("checks_ok"),
        "resource_count": health.get("resource_count"),
        "resource_consistent": health.get("resource_consistent"),
        "observation": observation,
        "observation_id": observation.get("id") or "",
        "observation_title": observation.get("title") or "",
        "observation_ok": observation.get("observation_ok"),
        "observation_kind": result.get("kind") or "",
        "observation_text": result.get("text") or "",
        "related_events": observation.get("related_events"),
        "operation_status": operation.get("status"),
        "operation_authenticated": operation.get("authenticated"),
        "operation_bytes": operation.get("bytes"),
        "log_source": log.get("source") or "",
        "log_bytes": log.get("bytes"),
        "log_lines": log.get("lines"),
        "log_app_lines": log.get("app_lines"),
        "channel_ok": channel.get("ok"),
        "channel_pre": channel.get("pre"),
        "channel_post": channel.get("post"),
        "prep": _prep_map(health),
        "errors": health.get("errors") or [],
    }


def _outcome_signature(side: dict) -> tuple:
    if side.get("observation"):
        return (
            bool(side.get("observation_ok")),
            side.get("observation_kind") or "",
            side.get("operation_status"),
            bool(side.get("operation_authenticated")),
            side.get("log_app_lines"),
            bool(side.get("channel_ok")) if side.get("channel_ok") is not None else None,
        )
    return (
        side.get("status"), bool(side.get("health_ok")),
        side.get("checks_ok"), side.get("checks_total"),
    )


def compare(a_path, b_path) -> dict:
    a, b = _side(a_path), _side(b_path)
    differences: list[str] = []
    missing: list[str] = []

    for side, name in ((a, "A"), (b, "B")):
        if not side["has_health"]:
            missing.append(f"{name} 侧动态观察记录")
        if not side["program_sha256"]:
            missing.append(f"{name} 侧程序摘要")
        if not side["profile_digest"]:
            missing.append(f"{name} 侧档案摘要")

    if a["program_sha256"] and b["program_sha256"] and \
            a["program_sha256"] != b["program_sha256"]:
        differences.append("程序摘要")
    if a["profile_digest"] and b["profile_digest"] and \
            a["profile_digest"] != b["profile_digest"]:
        differences.append("服务档案")
    if a["profile"] != b["profile"]:
        differences.append("档案名")
    if a["runtime"] != b["runtime"]:
        differences.append("运行时")
    if a["arch"] != b["arch"]:
        differences.append("架构")

    prep_rows = []
    for key in sorted(set(a["prep"]) | set(b["prep"])):
        left = a["prep"].get(key, UNRECORDED)
        right = b["prep"].get(key, UNRECORDED)
        prep_rows.append({"path": key, "a": left, "b": right,
                          "same": left == right})
    prep_diff = [item for item in prep_rows if not item["same"]]
    if prep_diff:
        differences.append("环境准备（" + "、".join(
            item["path"] for item in prep_diff[:4]) + "）")

    same_outcome = _outcome_signature(a) == _outcome_signature(b)
    if missing:
        status = "unknown_conditions"
    elif differences:
        status = "conditions_differ"
    else:
        status = "same_verified"

    notes: list[str] = []
    if status == "unknown_conditions":
        notes.append("关键条件缺失：无法确认两次是不是同一组条件。")
    if status == "same_verified" and not same_outcome:
        notes.append("条件相同但观察结果不同：保留差异并复核，可能是时序、端口占用或样本不同。")
    if status == "same_verified" and same_outcome:
        notes.append("条件与观察都一致，可作为该构建的回归基线。")
    if differences:
        notes.append("已知条件不同：" + "、".join(differences) +
                     "。只能并列观察，不能把差异归因到单一变量。")
    for side, name in ((a, "A"), (b, "B")):
        if not side["has_health"]:
            notes.append(f"{name} 侧没有可读取的动态观察记录。")

    return {
        "schema": SCHEMA,
        "a": a, "b": b,
        "same_input": bool(a["program_sha256"])
        and a["program_sha256"] == b["program_sha256"],
        "same_outcome": same_outcome,
        "prep_rows": prep_rows,
        "differences": differences,
        "missing": missing,
        "status": status,
        "status_text": STATUS_TEXT[status],
        "notes": notes,
    }


def _cell(value) -> str:
    if value is None or value == "":
        return UNRECORDED
    return str(value).replace("|", "\\|")


def markdown(cmp: dict) -> str:
    a, b = cmp["a"], cmp["b"]
    lines = [
        "# 两次动态观察对照", "",
        f"**结论**　{cmp['status_text']}", "",
        f"- A：`{a['dir']}`",
        f"- B：`{b['dir']}`", "",
        "## 一、输入与档案", "",
        "| 项 | A | B |", "| --- | --- | --- |",
        f"| 程序 SHA-256 | `{_cell(a['program_sha256'])}` | "
        f"`{_cell(b['program_sha256'])}` |",
        f"| 档案 | {_cell(a['profile'])}（版本 {_cell(a['profile_version'])}） | "
        f"{_cell(b['profile'])}（版本 {_cell(b['profile_version'])}） |",
        f"| 档案摘要 | `{_cell(a['profile_digest'])[:16]}` | "
        f"`{_cell(b['profile_digest'])[:16]}` |",
        f"| 运行时 / 架构 | {_cell(a['runtime'])} / {_cell(a['arch'])} | "
        f"{_cell(b['runtime'])} / {_cell(b['arch'])} |",
        "", "## 二、环境准备", "",
    ]
    if not cmp["prep_rows"]:
        lines.append("两侧都没有登记 rootfs 准备动作。")
    else:
        lines += ["| 路径 | A | B | 一致 |", "| --- | --- | --- | --- |"]
        for row in cmp["prep_rows"]:
            lines.append(
                f"| `{row['path']}` | {_cell(row['a'])} | {_cell(row['b'])} "
                f"| {'是' if row['same'] else '**否**'} |")
    lines += [
        "", "## 三、观察结果", "",
        "| 项 | A | B |", "| --- | --- | --- |",
        f"| 健康状态 | {_cell(a['status'])} | {_cell(b['status'])} |",
        f"| 服务启动 | {_cell(a['service_started'])} | {_cell(b['service_started'])} |",
        f"| 健康检查 | {_cell(a['checks_ok'])}/{_cell(a['checks_total'])} | "
        f"{_cell(b['checks_ok'])}/{_cell(b['checks_total'])} |",
        f"| 资源一致 | {_cell(a['resource_consistent'])}/{_cell(a['resource_count'])} | "
        f"{_cell(b['resource_consistent'])}/{_cell(b['resource_count'])} |",
    ]
    if a["observation"] or b["observation"]:
        lines += [
            f"| 登录/日志观察 | {_cell(a['observation_kind'])}"
            f"（完整={_cell(a['observation_ok'])}） | "
            f"{_cell(b['observation_kind'])}（完整={_cell(b['observation_ok'])}） |",
            f"| 操作请求 | HTTP {_cell(a['operation_status'])} / "
            f"{_cell(a['operation_bytes'])} 字节 | "
            f"HTTP {_cell(b['operation_status'])} / {_cell(b['operation_bytes'])} 字节 |",
            f"| 日志源 | {_cell(a['log_source'])} / {_cell(a['log_bytes'])} 字节 / "
            f"{_cell(a['log_lines'])} 行 | {_cell(b['log_source'])} / "
            f"{_cell(b['log_bytes'])} 字节 / {_cell(b['log_lines'])} 行 |",
            f"| 通道自检 | pre={_cell(a['channel_pre'])}, post={_cell(a['channel_post'])} | "
            f"pre={_cell(b['channel_pre'])}, post={_cell(b['channel_post'])} |",
        ]
    if cmp["notes"]:
        lines += ["", "## 四、注意事项", ""] + [f"- {note}" for note in cmp["notes"]]
    return "\n".join(lines) + "\n"

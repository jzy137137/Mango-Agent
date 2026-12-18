"""Offline observation pack: build, verify, attach.

This is the transport layer for dynamic observation. It does not execute the
firmware; a VM/host runner may produce the payload files.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from mango.observation import redaction

MANIFEST = "manifest.json"
SCHEMA = "observation-pack/1"
SHARE_SCHEMA = "mango-dynamic-share/1"


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(source_dir, output_zip, run_id, bundle_id=None):
    source = Path(source_dir)
    output = Path(output_zip)
    bundle_id = bundle_id or output.stem
    files = []
    for path in sorted(source.rglob("*")):
        if not path.is_file():
            continue
        files.append({"name": path.relative_to(source).as_posix(),
                      "sha256": _sha256(path), "size": path.stat().st_size})
    manifest = {"schema": SCHEMA, "kind": "observation", "run_id": run_id,
                "bundle_id": bundle_id,
                "created": datetime.now(timezone.utc).isoformat(),
                "files": files}
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(MANIFEST, json.dumps(manifest, ensure_ascii=False, indent=2))
        for item in files:
            archive.write(source / item["name"], "payload/" + item["name"])
    return manifest


def verify(pack_path):
    with zipfile.ZipFile(pack_path) as archive:
        manifest = json.loads(archive.read(MANIFEST).decode("utf-8"))
        if manifest.get("schema") != SCHEMA:
            return {"ok": False, "reason": "schema_mismatch", "manifest": manifest}
        for item in manifest.get("files", []):
            try:
                data = archive.read("payload/" + item["name"])
            except KeyError:
                return {"ok": False, "reason": "missing_file", "file": item["name"],
                        "manifest": manifest}
            if hashlib.sha256(data).hexdigest() != item["sha256"]:
                return {"ok": False, "reason": "hash_mismatch", "file": item["name"],
                        "manifest": manifest}
    return {"ok": True, "manifest": manifest}


def attach(pack_path, run_id):
    checked = verify(pack_path)
    if not checked["ok"]:
        return {"status": "rejected", "reason": checked["reason"]}
    if checked["manifest"].get("run_id") != run_id:
        return {"status": "rejected", "reason": "run_id_mismatch"}
    return {"status": "attached", "bundle_id": checked["manifest"].get("bundle_id"),
            "files": len(checked["manifest"].get("files", []))}


def _source_health(source: Path) -> tuple[dict, Path]:
    candidates = [source]
    if source.is_dir():
        candidates += [source / "out", source / "observe", source / "observations"]
    for directory in candidates:
        path = directory / "health.json" if directory.is_dir() else directory
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and isinstance(data.get("checks"), list):
                return data, directory
    raise ValueError("没有找到 health.json；分享需要一份支持档案健康结果")


def _path_strings(health: dict) -> list[str]:
    out = []
    for key in ("binary", "rootfs", "service_log", "report_json",
                "report_md", "report_html"):
        value = health.get(key)
        if isinstance(value, str) and value:
            out.append(value)
    profile = health.get("profile")
    if isinstance(profile, dict):
        for key in ("binary", "_path"):
            value = profile.get(key)
            if isinstance(value, str) and value:
                out.append(value)
    return sorted(set(out), key=len, reverse=True)


def _scrub_text(text: str, paths: list[str]) -> str:
    result = str(text)
    for value in paths:
        if value and value in result:
            result = result.replace(value, "〈宿主路径已隐藏〉")
    return result


def _scrub_tree(value, paths: list[str]):
    if isinstance(value, str):
        return _scrub_text(value, paths)
    if isinstance(value, list):
        return [_scrub_tree(item, paths) for item in value]
    if isinstance(value, dict):
        return {key: _scrub_tree(item, paths) for key, item in value.items()}
    return value


def _redact_line(value, *, probe: str = "") -> str:
    return redaction.line(str(value), probe)


def _sanitize_health(health: dict) -> dict:
    import copy

    data = copy.deepcopy(health)
    paths = _path_strings(health)
    data = _scrub_tree(data, paths)
    profile_summary = data.get("profile_summary") or {}
    model_binary = str(profile_summary.get("model_binary") or "")
    if model_binary:
        data["binary"] = model_binary
        if isinstance(data.get("profile"), dict):
            data["profile"]["binary"] = model_binary
    else:
        data.pop("binary", None)
        if isinstance(data.get("profile"), dict):
            data["profile"].pop("binary", None)
    data.pop("rootfs", None)
    data.pop("service_log", None)
    report_json = data.pop("report_json", None)
    report_md = data.pop("report_md", None)
    report_html = data.pop("report_html", None)
    if report_json or report_md or report_html:
        data["shared_report_json"] = "health.json"
        data["shared_report_md"] = "health.md"
        data["shared_report_html"] = "health.html"
    data.pop("pack", None)
    if isinstance(data.get("profile"), dict):
        data["profile"].pop("_path", None)

    if data.get("service_log_tail"):
        data["service_log_tail"] = "〈服务 stderr 日志未包含在分享包〉"
    for key in ("errors",):
        if isinstance(data.get(key), list):
            data[key] = [_redact_line(item) for item in data[key]]
    for item in data.get("log_files") or []:
        if isinstance(item, dict) and item.get("tail"):
            item["tail"] = "\n".join(
                _redact_line(line) for line in str(item["tail"]).splitlines())

    observation = data.get("observation")
    if isinstance(observation, dict):
        log = observation.get("log")
        if isinstance(log, dict):
            if isinstance(log.get("evidence_lines"), list):
                log["evidence_lines"] = [
                    _redact_line(line) for line in log["evidence_lines"]]
            for item in ([log.get("collector")] +
                         list(log.get("collectors") or [])):
                if not isinstance(item, dict):
                    continue
                if item.get("out"):
                    item["out"] = "\n".join(
                        _redact_line(line)
                        for line in str(item["out"]).splitlines())
                if item.get("error"):
                    item["error"] = _redact_line(item["error"])
        result = observation.get("result")
        if isinstance(result, dict):
            if result.get("excerpt"):
                result["excerpt"] = _redact_line(result["excerpt"])
            for key in ("events", "unattributed_events"):
                for item in result.get(key) or []:
                    if isinstance(item, dict) and item.get("excerpt"):
                        item["excerpt"] = _redact_line(item["excerpt"])
        if isinstance(observation.get("errors"), list):
            observation["errors"] = [
                _redact_line(item) for item in observation["errors"]]
    return data


def share(source, output=None, *, run_id=None) -> dict:
    """Create a sanitized ZIP of a profile-health result and its evidence."""
    from mango.observation import profile_health

    source = Path(source)
    health, base = _source_health(source)
    sanitized = _sanitize_health(health)
    target = sanitized.get("profile_summary") or {}
    target_sha = sanitized.get("binary_sha256") or ""
    source_name = source.name if source.name else "run"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bundle_id = (
        f"share-{target.get('model') or target_sha[:8] or 'dynamic'}-"
        f"{stamp}-{uuid.uuid4().hex[:4]}")
    if output is None:
        output = source.parent / f"{source_name}-share.zip"
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mango-share-") as tmp:
        stage = Path(tmp) / bundle_id
        stage.mkdir(parents=True)
        (stage / "health.json").write_text(
            json.dumps(sanitized, ensure_ascii=False, indent=2),
            encoding="utf-8")
        (stage / "health.html").write_text(
            profile_health._health_html(sanitized), encoding="utf-8")
        (stage / "health.md").write_text(
            profile_health._health_markdown(sanitized), encoding="utf-8")
        observation = sanitized.get("observation") or {}
        log = observation.get("log") if isinstance(observation, dict) else {}
        evidence_lines = []
        if isinstance(log, dict):
            evidence_lines = list(log.get("evidence_lines") or [])
        if evidence_lines:
            (stage / "login-evidence.log").write_text(
                "\n".join(evidence_lines) + "\n", encoding="utf-8")
        readme = [
            "# Mango 动态观察分享包", "",
            f"- 模型：{target.get('model') or target.get('name') or '未记录'}",
            f"- 程序：{target.get('model_binary') or '未记录'}",
            f"- 程序 SHA-256：`{target_sha or '未记录'}`",
            f"- 生成时间：{datetime.now(timezone.utc).isoformat()}", "",
            "本包只包含脱敏后的动态观察结果和证据；不包含 rootfs、目标服务程序、",
            "原始离线包或宿主文件路径。分享前仍应人工检查一次内容。", "",
            "观察记录不是漏洞结论，也不增加安全结论中的“已排除”计数。", "",
        ]
        (stage / "README.md").write_text(
            "\n".join(readme), encoding="utf-8")
        files = []
        for path in sorted(stage.iterdir()):
            if path.is_file():
                files.append({
                    "name": path.name, "sha256": _sha256(path),
                    "size": path.stat().st_size,
                })
        manifest = {
            "schema": SHARE_SCHEMA, "kind": "dynamic-share",
            "bundle_id": bundle_id, "created": datetime.now(timezone.utc).isoformat(),
            "run_id": run_id or sanitized.get("run_id") or "",
            "target": {"program_sha256": target_sha, "model": target.get("model") or "",
                       "profile": target.get("name") or ""},
            "files": files,
        }
        (stage / MANIFEST).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(stage.iterdir()):
                archive.write(path, path.name)
    return {
        "schema": SHARE_SCHEMA, "status": "shared", "bundle_id": bundle_id,
        "output": str(output.resolve()),
        "files": [item["name"] for item in files],
        "files_count": len(files), "target": manifest["target"],
    }

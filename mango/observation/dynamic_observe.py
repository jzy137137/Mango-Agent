"""Mango 动态观察：服务健康、静态资源一致性和服务日志。

这是观察层，不是漏洞判定层：它回答「在本次 qemu-user/chroot 环境中，
目标服务有没有起来、能返回哪些页面、响应是否与解包文件一致、本次运行
留下了什么日志」。这些记录不改变安全结论，也不增加「已排除」计数。

离线观察包把 observation JSON/Markdown、Study 报告和可选 evidence 文件
封进带清单与 SHA-256 的 zip，供另一端 verify/attach。
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import tempfile
import time
import urllib.parse
from pathlib import Path

from mango.dynamic import dynamic_runner
from mango.observation import observation

SCHEMA = "mango-observe/1"
PSEUDO_DIRS = {"proc", "sys", "dev"}
WEBROOT_CANDIDATES = (
    "webroot_ro", "webroot", "www", "web", "htdocs", "html", "www/html",
    "var/www", "usr/share/www", "etc_ro/web",
)
RESOURCE_EXTENSIONS = {".html", ".htm", ".css", ".js", ".txt", ".xml", ".svg",
                       ".png", ".jpg", ".jpeg", ".gif", ".ico"}
PREFERRED_RESOURCES = (
    "css/login.css", "css/style.css", "js/index.js", "js/login.js",
    "index.html", "main.html", "login.html",
)
DEFAULT_LOG_FILES = ("/var/log/messages", "/var/log/syslog", "/var/log/daemon.log")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_under(rootfs: Path, relative: str) -> Path | None:
    root = Path(rootfs).resolve()
    target = (root / str(relative).lstrip("/\\")).resolve()
    if target != root and root not in target.parents:
        return None
    return target


def _webroot_candidates(rootfs: str | Path) -> list[Path]:
    root = Path(rootfs)
    out = []
    for name in WEBROOT_CANDIDATES:
        candidate = root / name
        if candidate.is_dir():
            out.append(candidate)
    if not out:
        for base, dirs, files in os.walk(root):
            dirs[:] = [name for name in dirs if name not in PSEUDO_DIRS]
            if any(name.lower() in {"index.html", "main.html", "login.html"}
                   for name in files):
                out.append(Path(base))
                if len(out) >= 3:
                    break
    if root not in out:
        out.append(root)
    return out


def _choose_webroot(rootfs: str | Path) -> Path | None:
    candidates = _webroot_candidates(rootfs)
    for candidate in candidates:
        try:
            names = {path.name.lower() for path in candidate.iterdir()}
        except OSError:
            continue
        if names & {"index.html", "main.html", "login.html"}:
            return candidate
    for candidate in candidates:
        if any(candidate.iterdir()):
            return candidate
    return None


def _resource_url(resource: Path, webroot: Path) -> str:
    return "/" + resource.relative_to(webroot).as_posix()


def _resource_record(url: str, path: Path | None, rootfs: Path) -> dict:
    if path is None:
        return {"url": url, "file": None, "expected_sha256": None,
                "expected_size": None}
    return {
        "url": url,
        "file": path.relative_to(rootfs).as_posix(),
        "expected_sha256": _sha256_file(path),
        "expected_size": path.stat().st_size,
    }


def discover_resources(rootfs: str | Path, requested: list[str] | None = None,
                       limit: int = 5) -> list[dict]:
    """选择一个 webroot，挑可比较的静态文件（或按调用方给的 URL）。"""
    root = Path(rootfs)
    candidates = _webroot_candidates(root)
    chosen = _choose_webroot(root)
    if requested:
        out = []
        seen = set()
        for url in requested:
            raw = str(url or "").strip()
            if not raw:
                continue
            path_part = urllib.parse.urlsplit(raw).path
            if not path_part.startswith("/"):
                path_part = "/" + path_part
            rel = urllib.parse.unquote(path_part.lstrip("/"))
            if not rel or rel in seen:
                continue
            seen.add(rel)
            found = None
            for base in ([chosen] if chosen else []) + candidates:
                candidate = _safe_under(root, (base.relative_to(root) / rel).as_posix())
                if candidate and candidate.is_file():
                    found = candidate
                    break
            out.append(_resource_record(path_part, found, root))
        return out
    if not chosen:
        return []
    entries = []
    for base, dirs, files in os.walk(chosen):
        dirs[:] = [name for name in dirs if name not in PSEUDO_DIRS]
        for name in files:
            path = Path(base) / name
            if path.suffix.lower() not in RESOURCE_EXTENSIONS:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size <= 0 or size > 2 * 1024 * 1024:
                continue
            rel = path.relative_to(chosen).as_posix()
            entries.append((rel, path))
    def score(item):
        rel, path = item
        return (0 if rel in PREFERRED_RESOURCES else 1,
                {".css": 0, ".js": 1, ".html": 2, ".htm": 3}.get(
                    path.suffix.lower(), 9),
                len(rel.split("/")), rel)
    entries.sort(key=score)
    return [_resource_record(_resource_url(path, chosen), path, root)
            for _rel, path in entries[:max(0, limit)]]


def _snippet_bytes(data: bytes, limit: int = 120) -> str:
    text = data[:limit].decode("latin-1", "replace")
    return " ".join(text.split())


def _http_get(session, path: str, timeout: float,
              max_bytes: int = 8 * 1024 * 1024) -> dict:
    started = time.time()
    connection = None
    try:
        connection = http.client.HTTPConnection(
            session.host, int(session.port), timeout=timeout)
        headers = {
            "Host": f"{session.host}:{session.port}",
            "Connection": "close",
            "Accept-Encoding": "identity",
        }
        cookie = getattr(session, "cookie", "")
        if cookie:
            headers["Cookie"] = cookie
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(max_bytes + 1)
        truncated = len(body) > max_bytes
        if truncated:
            body = body[:max_bytes]
        return {"http_status": response.status, "resp_len": len(body),
                "body": body, "truncated": truncated,
                "elapsed": round(time.time() - started, 2), "error": ""}
    except Exception as exc:                            # noqa: BLE001
        return {"http_status": None, "resp_len": 0, "body": b"",
                "truncated": False, "elapsed": round(time.time() - started, 2),
                "error": f"{type(exc).__name__}: {exc}"}
    finally:
        if connection is not None:
            connection.close()


def _health_record(path: str, fetched: dict) -> dict:
    return {"path": path, "method": "GET", "http_status": fetched.get("http_status"),
            "resp_len": fetched.get("resp_len", 0),
            "elapsed": fetched.get("elapsed"),
            "snippet": _snippet_bytes(fetched.get("body") or b""),
            "error": fetched.get("error") or ""}


def _resource_result(definition: dict, fetched: dict) -> dict:
    body = fetched.get("body") or b""
    expected = definition.get("expected_sha256")
    result = dict(definition)
    result.update({
        "http_status": fetched.get("http_status"),
        "response_size": len(body),
        "response_sha256": _sha256_bytes(body) if fetched.get("http_status") is not None else None,
        "truncated": bool(fetched.get("truncated")),
        "elapsed": fetched.get("elapsed"),
        "snippet": _snippet_bytes(body),
        "error": fetched.get("error") or "",
        "match": None,
    })
    if fetched.get("error") and fetched.get("http_status") is None:
        result["status"] = "request-error"
    elif fetched.get("http_status") != 200:
        result["status"] = "http-error"
    elif expected is None:
        result["status"] = "unmapped"
    elif fetched.get("truncated"):
        result["status"] = "truncated"
    else:
        matched = (len(body) == definition.get("expected_size")
                   and _sha256_bytes(body) == expected)
        result["match"] = matched
        result["status"] = "consistent" if matched else "mismatch"
    return result


def _snapshot_logs(rootfs: Path, relative_paths: list[str]) -> dict:
    out = {}
    for relative in relative_paths:
        path = _safe_under(rootfs, relative)
        if path is None or not path.is_file():
            out[relative] = {"exists": False, "size": None, "sha256": None}
            continue
        out[relative] = {"exists": True, "size": path.stat().st_size,
                         "sha256": _sha256_file(path)}
    return out


def _log_changes(rootfs: Path, relative_paths: list[str], before: dict) -> list[dict]:
    out = []
    for relative in relative_paths:
        path = _safe_under(rootfs, relative)
        prior = before.get(relative) or {"exists": False, "size": None, "sha256": None}
        if path is None or not path.is_file():
            out.append({"path": relative, "exists": False, "changed": False,
                        "size_before": prior.get("size"), "size_after": None,
                        "tail": ""})
            continue
        size_after = path.stat().st_size
        sha_after = _sha256_file(path)
        changed = (not prior.get("exists") or prior.get("size") != size_after
                   or prior.get("sha256") != sha_after)
        tail = ""
        if changed:
            try:
                with path.open("rb") as stream:
                    if (prior.get("exists") and path.stat().st_size >= (prior.get("size") or 0)):
                        stream.seek(prior.get("size") or 0)
                    tail = stream.read(8192).decode("latin-1", "replace")
            except OSError:
                tail = ""
        out.append({"path": relative, "exists": True, "changed": bool(changed),
                    "size_before": prior.get("size"), "size_after": size_after,
                    "sha256_before": prior.get("sha256"),
                    "sha256_after": sha_after, "tail": tail})
    return out


def _report_section(result: dict) -> str:
    checks = result.get("health", {}).get("checks") or []
    resources = result.get("resources") or []
    log_files = result.get("log_files") or []
    lines = ["<!-- MANGO:OBSERVATION:BEGIN -->",
             "## 动态观察（服务健康 / 资源 / 日志）", "",
             f"- 状态：`{result.get('status')}`；服务启动："
             f"{result.get('service_started')}；HTTP 应答：{result.get('health_ok')}",
             f"- 健康检查 {len(checks)} 项，资源一致性 "
             f"{sum(1 for item in resources if item.get('status') == 'consistent')}"
             f"/{len(resources)}，日志文件 {sum(1 for item in log_files if item.get('changed'))}"
             f" 个发生变化。",
             "- 详细记录见 [observation.json](observation.json) / "
             "[observation.md](observation.md)。",
             ""]
    if result.get("service_log_tail"):
        lines += ["服务日志（尾部）：", "", "```", result["service_log_tail"][-2000:], "```", ""]
    lines += ["<!-- MANGO:OBSERVATION:END -->"]
    return "\n".join(lines)


def _markdown(result: dict) -> str:
    lines = ["# 动态观察", "",
             f"- 状态：`{result.get('status')}`",
             f"- 服务启动：{result.get('service_started')}；HTTP 应答：{result.get('health_ok')}",
             f"- 目标：`{result.get('binary')}`",
             f"- 运行时：{result.get('runtime')}；host `{result.get('host')}`:"
             f"{result.get('port')}", "",
             "> 观察记录只描述本次环境里的现象，不是漏洞结论。", ""]
    checks = result.get("health", {}).get("checks") or []
    lines += ["## 服务健康", "", "| 路径 | HTTP | 长度 | 错误 |", "|---|---:|---:|---|"]
    for check in checks:
        lines.append(f"| `{check.get('path')}` | {check.get('http_status')} | "
                     f"{check.get('resp_len')} | {check.get('error')} |")
    if not checks:
        lines.append("| — | — | — | 未执行 |")
    lines += ["", "## 静态资源一致性", "",
              "| URL | HTTP | 结果 | 响应字节 | 文件 |", "|---|---:|---|---:|---|"]
    for item in result.get("resources") or []:
        lines.append(f"| `{item.get('url')}` | {item.get('http_status')} | "
                     f"{item.get('status')} | {item.get('response_size')} | "
                     f"{item.get('file') or '—'} |")
    if not result.get("resources"):
        lines.append("| — | — | 未发现可比较资源 | — | — |")
    lines += ["", "## 日志观察", ""]
    for item in result.get("log_files") or []:
        lines.append(f"- `{item.get('path')}`：exists={item.get('exists')}，"
                     f"changed={item.get('changed')}，"
                     f"{item.get('size_before')} → {item.get('size_after')} 字节")
    if result.get("service_log_size") is not None:
        lines.append(f"- 服务日志：{result.get('service_log_size')} 字节，"
                     f"`{result.get('service_log')}`")
    if result.get("service_log_tail"):
        lines += ["", "```", result["service_log_tail"][-4000:], "```"]
    return "\n".join(lines) + "\n"


def run_for_folder(folder, *, binary: str | None = None, rootfs: str | None = None,
                   arch: str | None = None, port: int = 80,
                   host: str = "127.0.0.1", bootstrap_path: str | None = None,
                   timeout: float = 6.0, health_paths: list[str] | None = None,
                   resources: list[str] | None = None,
                   log_files: list[str] | None = None,
                   service_log: str | None = None, pack: str | None = None,
                   run_id: str | None = None, profile: str | None = None,
                   log=print) -> dict:
    if profile:
        from mango.observation import profile_health
        return profile_health.run_for_folder(
            folder, profile=profile, binary=binary, rootfs=rootfs, arch=arch,
            port=port, host=host, bootstrap_path=bootstrap_path,
            timeout=timeout, log_files=log_files, service_log=service_log,
            pack=pack, run_id=run_id, log=log)
    folder = Path(folder)
    report = {}
    report_path = folder / "report.json"
    if report_path.is_file():
        report = json.loads(report_path.read_text(encoding="utf-8"))
    binary = str(Path(binary).resolve()) if binary else report.get("binary")
    if not binary or not Path(binary).is_file():
        raise ValueError("二进制不存在；请用 --binary 指定，或提供包含 report.json 的 Study 目录")
    expected = str(report.get("binary_sha256") or "").lower()
    actual = dynamic_runner.sha256_file(binary)
    if expected and expected != actual:
        raise ValueError("二进制哈希与报告不一致")
    if not rootfs:
        try:
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(Path(binary))
            rootfs = str(located) if located else None
        except Exception:                                  # noqa: BLE001
            rootfs = None
    if not rootfs or not Path(rootfs).is_dir():
        raise ValueError("需要 rootfs 才能做服务健康/资源/日志观察")
    root = Path(rootfs)
    arch = arch or dynamic_runner.guess_arch(binary)
    runtime = dynamic_runner.find_runtime(arch, rootfs, binary)
    if not runtime:
        raise ValueError("没有找到 qemu-user 运行时；Windows 上只能做静态分析")
    health_paths = list(health_paths or ["/"])
    if bootstrap_path and bootstrap_path not in health_paths:
        health_paths.append(bootstrap_path)
    resource_defs = discover_resources(rootfs, requested=resources)
    log_rel = list(log_files if log_files is not None else DEFAULT_LOG_FILES)
    before_logs = _snapshot_logs(root, log_rel)
    service_log = Path(service_log) if service_log else folder / "observation-service.log"
    session = None
    started = False
    errors = []
    health = []
    resource_rows = []
    try:
        for attempt in range(2):
            session = dynamic_runner.ServiceSession(
                runtime, port=port, host=host, bootstrap_path=bootstrap_path,
                capture_log=service_log, log=log)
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
            for path in health_paths:
                fetched = _http_get(session, path, timeout)
                health.append(_health_record(path, fetched))
                if fetched.get("error"):
                    errors.append(f"health {path}: {fetched['error']}")
            for definition in resource_defs:
                fetched = _http_get(session, definition["url"], timeout)
                resource_rows.append(_resource_result(definition, fetched))
                if fetched.get("error"):
                    errors.append(f"resource {definition['url']}: {fetched['error']}")
    finally:
        if session is not None:
            session.stop()
    log_changes = _log_changes(root, log_rel, before_logs)
    service_log_bytes = 0
    service_log_tail = ""
    if service_log.is_file():
        service_log_bytes = service_log.stat().st_size
        with service_log.open("rb") as stream:
            stream.seek(max(0, service_log_bytes - 4000))
            service_log_tail = stream.read().decode("latin-1", "replace")
    health_ok = any(check.get("http_status") is not None for check in health)
    if not started:
        status = "service-not-listening"
    elif not health_ok:
        status = "started-without-http-response"
    else:
        status = "observed"
    resources_count = len(resource_rows)
    consistent = sum(1 for item in resource_rows if item.get("status") == "consistent")
    mismatched = sum(1 for item in resource_rows if item.get("status") == "mismatch")
    result = {
        "schema": SCHEMA,
        "status": status,
        "service_started": bool(started),
        "health_ok": bool(health_ok),
        "binary": binary,
        "binary_sha256": actual,
        "rootfs": str(root),
        "arch": arch,
        "runtime": runtime.get("label"),
        "host": host,
        "port": port,
        "bootstrap_path": bootstrap_path,
        "generated_at": time.time(),
        "health": {"checks": health},
        "resources": resource_rows,
        "resource_count": resources_count,
        "resource_consistent": consistent,
        "resource_mismatch": mismatched,
        "log_files": log_changes,
        "service_log": str(service_log),
        "service_log_size": service_log_bytes,
        "service_log_tail": service_log_tail,
        "errors": errors,
        "note": "观察记录不等于漏洞结论；no-listener/no-crash 都不增加排除计数。",
    }
    json_path = folder / "observation.json"
    md_path = folder / "observation.md"
    result["report_json"] = str(json_path)
    result["report_md"] = str(md_path)
    json_text = json.dumps(result, ensure_ascii=False, indent=2)
    json_path.write_text(json_text, encoding="utf-8")
    md_path.write_text(_markdown(result), encoding="utf-8")
    # Update an existing Study report without changing its triage/bucket logic.
    if report_path.is_file():
        report["observation"] = {
            "schema": SCHEMA, "status": status,
            "service_started": bool(started), "health_ok": bool(health_ok),
            "resource_count": resources_count,
            "resource_consistent": consistent,
            "resource_mismatch": mismatched,
            "report_json": str(json_path), "report_md": str(md_path),
        }
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                               encoding="utf-8")
        md_file = folder / "report.md"
        if md_file.is_file():
            text = md_file.read_text(encoding="utf-8")
            begin, end = "<!-- MANGO:OBSERVATION:BEGIN -->", "<!-- MANGO:OBSERVATION:END -->"
            if begin in text and end in text:
                before, rest = text.split(begin, 1)
                text = before + rest.split(end, 1)[1]
            md_file.write_text(text.rstrip() + "\n\n" + _report_section(result) + "\n",
                               encoding="utf-8")
    if pack:
        pack_path = Path(pack)
        pack_path.parent.mkdir(parents=True, exist_ok=True)
        rid = run_id or report.get("run_id") or folder.name
        with tempfile.TemporaryDirectory(prefix="mango-observe-") as tmp:
            stage = Path(tmp)
            for source, name in ((json_path, "observation.json"),
                                 (md_path, "observation.md"),
                                 (folder / "report.json", "report.json"),
                                 (folder / "dynamic.json", "dynamic.json"),
                                 (folder / "bof.json", "bof.json"),
                                 (service_log, service_log.name)):
                if source.is_file():
                    target = stage / name
                    if source.resolve() != target.resolve():
                        target.write_bytes(source.read_bytes())
            manifest = observation.build(stage, pack_path, rid,
                                         bundle_id=pack_path.stem)
            verified = observation.verify(pack_path)
            result["pack"] = {"path": str(pack_path), "run_id": rid,
                              "bundle_id": pack_path.stem,
                              "files": len(manifest.get("files", [])),
                              "verified": bool(verified.get("ok"))}
    return result

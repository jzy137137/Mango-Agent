"""Offline support-profile observation bundles: pack, run-side support, attach.

The host creates a self-contained tar.gz carrying a target rootfs, one support
profile, the Mango module closure needed by profile health observation, and an
optional target setup script.  A Linux VM executes the bundle's own
``run.sh``; this module's ``attach_result`` verifies the returned package and
merges the health observation into the Study run.  Static rules and the normal
Agent loop are untouched.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

from mango.observation import support_profiles

ROOT = Path(__file__).resolve().parents[2]
PACKAGE_DIR = Path(__file__).resolve().parents[1]
BUNDLE_SCHEMA = "mango-offline-bundle/1"
TASK_SCHEMA = "mango-offline-task/1"
RESULT_SCHEMA = "mango-offline-result/1"
EXPORT_SCHEMA = "mango-offline-export/1"
EXECUTION_SCHEMA = "mango-offline-execution/1"
EXECUTION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
OFFLINE_DIR = "offline"
RUNNER_ENTRY = ("profile_health", "support_profiles", "dynamic_observe",
                "dynamic_runner", "observation")


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _write_json_atomic(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _safe_rel(name) -> str:
    text = str(name).replace("\\", "/")
    if not text or text.startswith("/") or ".." in Path(text).parts:
        raise ValueError(f"unsafe relative path: {name}")
    return text


def _module_closure(entries=("profile_health",)) -> list[str]:
    """Return the package module names carried in the offline runner.

    Modules now import each other through ``mango.*`` packages, so the bundle
    copies the complete package tree instead of reconstructing a fragile flat
    closure.  Keeping the public summary as short names preserves the existing
    bundle report format.
    """
    return sorted(path.stem for path in PACKAGE_DIR.rglob("*.py")
                  if path.name != "__init__.py")


def _tar_member_sha(tar_path: Path, rel: str) -> str:
    wanted = rel.replace("\\", "/").lstrip("./")
    with tarfile.open(tar_path, "r:*") as archive:
        for member in archive.getmembers():
            name = member.name.replace("\\", "/")
            while name.startswith("./"):
                name = name[2:]
            if name == wanted and member.isfile():
                stream = archive.extractfile(member)
                digest = hashlib.sha256()
                if stream is not None:
                    for chunk in iter(lambda: stream.read(1 << 20), b""):
                        digest.update(chunk)
                return digest.hexdigest()
    raise ValueError(f"rootfs archive 里找不到 {rel}")


def _rootfs_tar(root: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w:gz", compresslevel=6) as archive:
        def normalize(info):
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if os.name == "nt":
                if info.isdir():
                    info.mode = 0o755
                elif info.isfile():
                    try:
                        with (root / info.name).open("rb") as stream:
                            head = stream.read(4)
                    except OSError:
                        head = b""
                    info.mode = 0o755 if (head == b"\x7fELF" or head[:2] == b"#!") else 0o644
            return info

        for entry in sorted(root.iterdir(), key=lambda item: item.name):
            name = entry.name
            if name in ("proc", "sys"):
                try:
                    info = archive.gettarinfo(str(entry), arcname=name)
                    archive.addfile(normalize(info))
                except OSError:
                    pass
                continue
            archive.add(entry, arcname=name, recursive=True, filter=normalize)


def _profile_context(run_dir: Path, report: dict, profile_name: str | None,
                     binary: str | None, rootfs: str | None,
                     rootfs_tar: str | None) -> dict:
    profiles = support_profiles.load_profiles()
    if rootfs and rootfs_tar:
        raise ValueError("--rootfs 和 --rootfs-tar 只能给一个")
    if rootfs_tar:
        if not profile_name or profile_name == "auto":
            raise ValueError("使用 --rootfs-tar 时必须显式指定 --profile")
        profile = profiles.get(profile_name)
        if not profile:
            raise ValueError(f"没有名为 {profile_name} 的服务档案")
        binary_rel = _safe_rel(((profile.get("firmware") or {}).get("binary")
                                or (profile.get("service") or {}).get("binary") or ""))
        actual = _tar_member_sha(Path(rootfs_tar), binary_rel)
    else:
        rootfs_value = rootfs
        if not rootfs_value:
            binary_value = binary or report.get("binary")
            if binary_value and Path(binary_value).is_file():
                try:
                    from mango.analysis import page_endpoint_analysis
                    located = page_endpoint_analysis.locate_rootfs(Path(binary_value))
                    rootfs_value = str(located) if located else None
                except Exception:                              # noqa: BLE001
                    rootfs_value = None
        if not rootfs_value or not Path(rootfs_value).is_dir():
            raise ValueError("离线打包需要 rootfs（--rootfs、--rootfs-tar 或可自动定位的目录）")
        root = Path(rootfs_value)
        binary_file = None
        if binary and Path(binary).is_file():
            binary_file = str(Path(binary).resolve())
        if profile_name in (None, "", "auto"):
            try:
                from mango.observation import observation_registry
                observed_profile = observation_registry.resolve_profile(
                    root, profiles, binary=binary_file)
            except Exception:                              # noqa: BLE001
                observed_profile = None
            if observed_profile:
                profile_name = observed_profile
        profile, reason = support_profiles.match_profile(
            root, name=profile_name or "auto",
            binary=binary_file, profiles=profiles)
        if not profile:
            raise ValueError(reason)
        binary_rel = _safe_rel(((profile.get("firmware") or {}).get("binary")
                                or (profile.get("service") or {}).get("binary") or ""))
        target_binary = root / binary_rel
        if not target_binary.is_file():
            raise ValueError(f"rootfs 里找不到档案登记程序：{binary_rel}")
        actual = _sha256_path(target_binary)
    expected = str((profile.get("firmware") or {}).get("elf_sha256") or "").lower()
    if not expected or actual != expected:
        raise ValueError("目标 ELF 与档案 elf_sha256 不一致；拒绝打包")
    service = profile.get("service") or {}
    setup_rel = profile.get("offline_setup")
    profile_path = Path(profile.get("_path") or "")
    setup_path = None
    if setup_rel:
        candidate = Path(setup_rel)
        if not candidate.is_absolute():
            candidate = profile_path.parent / candidate
        if not candidate.is_file():
            raise ValueError(f"找不到档案 setup 脚本：{candidate}")
        setup_path = candidate.resolve()
    assets = []
    for index, item in enumerate(profile.get("offline_assets") or []):
        if not isinstance(item, dict) or not item.get("src") or not item.get("dst"):
            raise ValueError("offline_assets 每项需要 src 和 dst")
        src = Path(str(item["src"]))
        if not src.is_absolute():
            src = profile_path.parent / src
        if not src.is_file():
            raise ValueError(f"找不到离线资产：{src}")
        assets.append({"src": src.resolve(),
                       "dest": _safe_rel(item["dst"]), "index": index})
    binary_report = str(report.get("binary_sha256") or "").lower()
    if binary_report and binary_report != actual:
        raise ValueError("目标 ELF 哈希与 Study 报告不一致")
    run_id = report.get("run_id") or run_dir.name
    return {
        "profile": profile, "profile_name": str(profile.get("name") or profile_name),
        "rootfs": str(Path(rootfs).resolve()) if rootfs else None,
        "rootfs_tar": str(Path(rootfs_tar).resolve()) if rootfs_tar else None,
        "binary_rel": binary_rel, "binary_sha256": actual,
        "host": (str(service.get("host") or "127.0.0.1")),
        "port": int(service.get("port") or 80),
        "bootstrap": service.get("bootstrap"),
        "arch": profile.get("arch") or "",
        "env": profile.get("runtime_env") or {},
        "setup_path": setup_path, "assets": assets, "run_id": run_id,
    }


def _add_tree_tar(bundle_dir: Path, dest: Path, arcroot: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    with tarfile.open(tmp, "w:gz") as archive:
        def filter_mode(info):
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            name = info.name.rsplit("/", 1)[-1]
            if info.isdir() or name in ("run.sh", "setup.sh"):
                info.mode = 0o755
            elif info.isfile():
                info.mode = 0o644
            return info
        archive.add(bundle_dir, arcname=arcroot, recursive=True, filter=filter_mode)
    os.replace(tmp, dest)


def _bundle_readme(task: dict, profile: dict) -> str:
    return "\n".join([
        "# Mango 离线观察包", "",
        f"- bundle：`{task['bundle_id']}`",
        f"- run_id：`{task['run_id']}`",
        f"- 服务档案：`{task['profile']}`（{profile.get('display') or ''}）",
        f"- 目标：{task['host']}:{task['port']}，bootstrap `{task.get('bootstrap') or ''}`",
        "", "## 在 Linux VM 执行", "",
        "需要 root、对应架构的 `qemu-*-static` 和 binfmt_misc 条目；"
        "目标的额外环境由档案提供的 setup 脚本准备。", "",
        "```sh",
        "tar xzf observation-bundle-*.tar.gz",
        f"cd {task['bundle_id']}",
        "./run.sh --doctor",
        "sudo ./run.sh --out ../result.tar.gz",
        "```", "",
        "把 `result.tar.gz` 带回主机后：", "",
        "```powershell",
        "python -X utf8 agent.py offline attach <study-run-dir> result.tar.gz",
        "```", "",
    ])


def pack_bundle(run_dir, *, profile_name: str | None = "auto",
                binary: str | None = None, rootfs: str | None = None,
                rootfs_tar: str | None = None, host: str | None = None,
                port: int | None = None, bootstrap: str | None = None,
                output: str | None = None, run_id: str | None = None,
                log=print) -> dict:
    run_dir = Path(run_dir)
    report_path = run_dir / "report.json"
    if not report_path.is_file():
        raise ValueError(f"{run_dir} 不是 Study 运行目录（缺少 report.json）")
    report = _read_json(report_path, {}) or {}
    context = _profile_context(run_dir, report, profile_name, binary, rootfs, rootfs_tar)
    profile = context["profile"]
    if host is not None:
        context["host"] = str(host)
    if port is not None:
        context["port"] = int(port)
    if bootstrap is not None:
        context["bootstrap"] = bootstrap
    if run_id:
        context["run_id"] = run_id
    with tempfile.TemporaryDirectory(prefix="mango-offline-pack-") as tmp:
        stage = Path(tmp) / "bundle"
        (stage / "input").mkdir(parents=True)
        (stage / "runner" / "data" / "service-profiles").mkdir(parents=True)
        observations_dir = stage / "runner" / "data" / "observations"
        observations_dir.mkdir(parents=True, exist_ok=True)
        for path in sorted((ROOT / "data" / "observations").glob("*.json")):
            shutil.copy2(path, observations_dir / path.name)
        # Rootfs archive first, because its digest becomes part of bundle_id.
        if context["rootfs_tar"]:
            shutil.copyfile(context["rootfs_tar"], stage / "input" / "rootfs.tar.gz")
        else:
            _rootfs_tar(Path(context["rootfs"]), stage / "input" / "rootfs.tar.gz")
        rootfs_sha = _sha256_path(stage / "input" / "rootfs.tar.gz")
        safe_run = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(context["run_id"]))[:36] or "run"
        bundle_id = (f"obs-{safe_run}-{context['profile_name']}-{rootfs_sha[:8]}-"
                     f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-"
                     f"{uuid.uuid4().hex[:4]}")
        modules = _module_closure(RUNNER_ENTRY)
        shutil.copytree(PACKAGE_DIR, stage / "runner" / "mango",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        clean_profile = {key: value for key, value in profile.items()
                         if not str(key).startswith("_")}
        profile_file = (Path("runner") / "data" / "service-profiles" /
                        f"{context['profile_name']}.json")
        (stage / profile_file).write_text(
            json.dumps(clean_profile, ensure_ascii=False, indent=2), encoding="utf-8")
        assets_task = []
        for asset in context["assets"]:
            target = stage / "input" / "assets" / f"{asset['index']}_{asset['src'].name}"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(asset["src"], target)
            assets_task.append({"bundle_path": target.relative_to(stage).as_posix(),
                                "dest": asset["dest"]})
        setup_task = None
        if context["setup_path"]:
            setup_bytes = context["setup_path"].read_bytes().replace(b"\r\n", b"\n")
            (stage / "input" / "setup.sh").write_bytes(setup_bytes)
            setup_task = "input/setup.sh"
        task = {
            "schema": TASK_SCHEMA, "bundle_id": bundle_id,
            "run_id": context["run_id"], "profile": context["profile_name"],
            "profile_file": profile_file.as_posix(),
            "binary": context["binary_rel"], "binary_sha256": context["binary_sha256"],
            "arch": context["arch"], "host": context["host"], "port": context["port"],
            "bootstrap": context["bootstrap"], "timeout": 8.0,
            "rootfs_archive": "input/rootfs.tar.gz",
            "setup_script": setup_task, "assets": assets_task,
            "env": {str(k): str(v) for k, v in (context["env"] or {}).items()},
        }
        _write_json(stage / "task.json", task)
        shutil.copy2(PACKAGE_DIR / "observation" / "offline_runner.py",
                     stage / "runner" / "offline_runner.py")
        # write_bytes, not write_text: on Windows write_text would turn these
        # LF line endings into CRLF and dash would reject the second line.
        (stage / "run.sh").write_bytes(
            b"#!/bin/sh\nset -eu\n"
            b"export PYTHONDONTWRITEBYTECODE=1\n"
            b"HERE=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n"
            b"exec python3 \"$HERE/runner/offline_runner.py\" --bundle \"$HERE\" \"$@\"\n")
        (stage / "README.md").write_text(_bundle_readme(task, profile), encoding="utf-8")
        manifest_files = []
        for path in sorted(stage.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(stage).as_posix()
            manifest_files.append({"name": rel, "sha256": _sha256_path(path),
                                   "size": path.stat().st_size})
        manifest = {"schema": BUNDLE_SCHEMA, "bundle_id": bundle_id,
                    "created": time.time(), "profile": context["profile_name"],
                    "rootfs_sha256": rootfs_sha,
                    "task_sha256": _sha256_path(stage / "task.json"),
                    "files": manifest_files}
        _write_json(stage / "manifest.json", manifest)
        # Keep bundle members slightly in the past so a VM whose clock is a
        # second or two behind does not print GNU tar future-timestamp noise.
        past = time.time() - 3600
        for path in [stage] + list(stage.rglob("*")):
            try:
                os.utime(path, (past, past))
            except (OSError, NotImplementedError):
                pass
        out = (Path(output).resolve() if output
               else (run_dir / OFFLINE_DIR / "bundles" /
                     f"observation-bundle-{bundle_id}.tar.gz").resolve())
        out.parent.mkdir(parents=True, exist_ok=True)
        _add_tree_tar(stage, out, bundle_id)
        bundle_sha = _sha256_path(out)
        export = {
            "schema": EXPORT_SCHEMA, "run_id": context["run_id"],
            "bundle_id": bundle_id, "bundle_path": str(out),
            "bundle_sha256": bundle_sha, "bundle_bytes": out.stat().st_size,
            "profile": context["profile_name"],
            "task_sha256": manifest["task_sha256"],
            "bundle_manifest_sha256": _sha256_path(stage / "manifest.json"),
            "execution_contract": 2,
            "rootfs_sha256": rootfs_sha, "generated_at": time.time(),
        }
        export_path = run_dir / OFFLINE_DIR / "exports" / f"{bundle_id}.json"
        _write_json(export_path, export)
    summary = {
        "schema": BUNDLE_SCHEMA, "bundle_id": bundle_id,
        "bundle": str(out), "bundle_sha256": bundle_sha,
        "run_id": context["run_id"], "profile": context["profile_name"],
        "profile_display": profile.get("display"),
        "host": context["host"], "port": context["port"],
        "bootstrap": context["bootstrap"], "binary": context["binary_rel"],
        "rootfs_tar_sha256": rootfs_sha, "files": len(manifest["files"]),
        "bundle_manifest_sha256": export["bundle_manifest_sha256"],
        "export_record": str(export_path),
        "modules": modules,
    }
    log(f"离线观察包：{out}")
    log(f"bundle_id={bundle_id}；rootfs={rootfs_sha[:12]}；"
        f"{len(manifest['files'])} 个文件")
    return summary


def _verify_result_manifest(result_dir: Path) -> dict:
    manifest = _read_json(result_dir / "manifest.json")
    if not isinstance(manifest, dict) or manifest.get("schema") != RESULT_SCHEMA:
        raise ValueError("result manifest schema mismatch")
    for item in manifest.get("files") or []:
        rel = _safe_rel(item.get("name", ""))
        path = result_dir / rel
        if not path.is_file():
            raise ValueError(f"result file missing: {rel}")
        if _sha256_path(path) != str(item.get("sha256") or ""):
            raise ValueError(f"result file hash mismatch: {rel}")
    return manifest


def _safe_extract_result(pack: Path, dest: Path) -> None:
    with tarfile.open(pack, "r:*") as archive:
        total = 0
        for member in archive.getmembers():
            name = member.name.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"unsafe result member: {member.name}")
            total += max(0, member.size)
            if total > 2 * 1024 * 1024 * 1024:
                raise ValueError("result archive expands beyond the size limit")
        try:
            archive.extractall(dest, filter="data")
        except TypeError:
            archive.extractall(dest)


def _execution_id_from_manifest(manifest: dict, result_sha256: str) -> tuple[str, str]:
    """Return a stable idempotency key for one VM execution.

    Bundles produced by the current packer carry a runner-generated id.  Older
    bundles did not, so a legacy result is keyed by its own archive digest.
    That still makes re-attaching the same old archive idempotent without
    pretending it was a newly observed execution.
    """
    raw = str(manifest.get("execution_id") or "").strip()
    if raw:
        if not EXECUTION_ID_RE.fullmatch(raw):
            raise ValueError("execution_id 不合法")
        return raw, "result_manifest"
    return "legacy-" + result_sha256[:24], "derived_from_result_sha256"


def _load_receipt(path: Path) -> dict | None:
    if not path.exists():
        return None
    receipt = _read_json(path)
    if not isinstance(receipt, dict) or receipt.get("schema") != EXECUTION_SCHEMA:
        raise ValueError(f"执行收据损坏或不兼容：{path}")
    return receipt


def _receipt_conflict(previous: dict, manifest: dict, result_sha256: str) -> None:
    if previous.get("result_sha256") != result_sha256:
        raise ValueError(
            "execution_id 冲突：同一执行号对应了不同的结果包摘要")
    if previous.get("bundle_id") != manifest.get("bundle_id"):
        raise ValueError("execution_id 冲突：同一执行号对应了不同的 bundle")
    if previous.get("task_sha256") != manifest.get("task_sha256"):
        raise ValueError("execution_id 冲突：同一执行号对应了不同的 task 摘要")
    old_manifest_sha = str(previous.get("bundle_manifest_sha256") or "")
    new_manifest_sha = str(manifest.get("bundle_manifest_sha256") or "")
    if old_manifest_sha and new_manifest_sha and old_manifest_sha != new_manifest_sha:
        raise ValueError("execution_id 冲突：同一执行号对应了不同的 bundle manifest")


def attach_result(run_dir, result_pack, *, log=print) -> dict:
    run_dir = Path(run_dir)
    report_path = run_dir / "report.json"
    report = _read_json(report_path)
    if not isinstance(report, dict):
        raise ValueError(f"{run_dir} 不是 Study 运行目录（缺少 report.json）")
    pack = Path(result_pack)
    result_sha256 = _sha256_path(pack)
    with tempfile.TemporaryDirectory(prefix="mango-offline-attach-") as tmp:
        extracted = Path(tmp) / "result"
        extracted.mkdir()
        _safe_extract_result(pack, extracted)
        manifest = _verify_result_manifest(extracted)
        bundle_id = _safe_rel(str(manifest.get("bundle_id") or ""))
        if "/" in bundle_id or "\\" in bundle_id:
            raise ValueError("bundle_id 不合法")
        export_path = run_dir / OFFLINE_DIR / "exports" / f"{bundle_id}.json"
        export = _read_json(export_path)
        if not isinstance(export, dict):
            raise ValueError("找不到该 bundle 的导出记录；可能不是本 Study 导出的包")
        if manifest.get("run_id") != export.get("run_id"):
            raise ValueError("run_id 不匹配")
        if manifest.get("task_sha256") != export.get("task_sha256"):
            raise ValueError("task 摘要不匹配")
        if manifest.get("profile") != export.get("profile"):
            raise ValueError("服务档案不匹配")
        export_manifest_sha = str(export.get("bundle_manifest_sha256") or "")
        manifest_sha = str(manifest.get("bundle_manifest_sha256") or "")
        if export_manifest_sha:
            if not manifest_sha:
                raise ValueError("结果缺少 bundle manifest 摘要")
            if manifest_sha != export_manifest_sha:
                raise ValueError("bundle manifest 摘要不匹配")
        if export.get("execution_contract") == 2 and not manifest.get("execution_id"):
            raise ValueError("结果缺少 execution_id")
        current_run = report.get("run_id")
        if current_run and current_run != export.get("run_id"):
            raise ValueError("结果对应的 Study run 与当前目录不一致")
        execution_id, execution_source = _execution_id_from_manifest(
            manifest, result_sha256)
        receipt_path = (run_dir / OFFLINE_DIR / "executions" /
                        f"{execution_id}.json")
        previous = _load_receipt(receipt_path)
        if previous is not None:
            _receipt_conflict(previous, manifest, result_sha256)
            stored_previous = Path(str(previous.get("result_path") or ""))
            if not stored_previous.is_file():
                raise ValueError("重复导入失败：收据记录的结果文件已丢失")
            if _sha256_path(stored_previous) != result_sha256:
                raise ValueError("重复导入失败：已存结果文件摘要与收据不一致")
            now = time.time()
            previous["attach_count"] = int(previous.get("attach_count") or 1) + 1
            previous["duplicate_count"] = int(previous.get("duplicate_count") or 0) + 1
            previous["last_attempt_at"] = now
            _write_json_atomic(receipt_path, previous)
            summary = {
                "status": "duplicate", "import_result": "duplicate",
                "execution_id": execution_id,
                "execution_id_source": previous.get("execution_id_source"),
                "bundle_id": bundle_id,
                "result_status": manifest.get("status"),
                "health_ok": manifest.get("health_ok"),
                "checks_ok": manifest.get("checks_ok"),
                "checks_total": manifest.get("checks_total"),
                "imported": [], "result": str(pack),
                "stored": str(stored_previous),
                "report": str(report_path), "receipt": str(receipt_path),
                "result_sha256": result_sha256,
            }
            log("离线结果已导入过，本次为幂等重复："
                f"execution={execution_id} bundle={bundle_id}")
            return summary
        results_dir = run_dir / OFFLINE_DIR / "results"
        results_dir.mkdir(parents=True, exist_ok=True)
        stored = results_dir / f"{bundle_id}.{execution_id}.tar.gz"
        shutil.copyfile(pack, stored)
        files_dir = extracted / "files"
        health_json = files_dir / "health.json"
        health_obj = _read_json(health_json)
        imported = []
        if isinstance(health_obj, dict):
            for name in ("health.json", "health.md", "health.html",
                         "dynamic-report.html", "dynamic-report.json"):
                source = files_dir / name
                if source.is_file():
                    shutil.copy2(source, run_dir / name)
                    imported.append(name)
            from mango.observation import profile_health
            profile_health._attach_report(
                run_dir, report_path, report, health_obj,
                run_dir / "health.json", run_dir / "health.md",
                run_dir / "health.html")
        report_after = _read_json(report_path, report) or {}
        report_after["offline"] = {
            "bundle_id": bundle_id, "result": str(stored),
            "result_sha256": result_sha256,
            "execution_id": execution_id,
            "execution_id_source": execution_source,
            "bundle_manifest_sha256": manifest_sha,
            "execution_receipt": str(receipt_path),
            "status": manifest.get("status"), "health_ok": manifest.get("health_ok"),
            "profile": manifest.get("profile"),
        }
        _write_json(report_path, report_after)
        now = time.time()
        export["attached_at"] = now
        export["result_sha256"] = result_sha256
        export["result_path"] = str(stored)
        export["execution_id"] = execution_id
        _write_json(export_path, export)
        receipt = {
            "schema": EXECUTION_SCHEMA,
            "execution_id": execution_id,
            "execution_id_source": execution_source,
            "bundle_id": bundle_id,
            "bundle_sha256": export.get("bundle_sha256"),
            "bundle_manifest_sha256": manifest_sha,
            "task_sha256": manifest.get("task_sha256"),
            "result_sha256": result_sha256,
            "result_path": str(stored),
            "result_status": manifest.get("status"),
            "health_ok": manifest.get("health_ok"),
            "checks_ok": manifest.get("checks_ok"),
            "checks_total": manifest.get("checks_total"),
            "profile": manifest.get("profile"),
            "runner_version": manifest.get("runner_version"),
            "started_at": manifest.get("started_at"),
            "finished_at": manifest.get("finished_at"),
            "first_attached_at": now,
            "last_attempt_at": now,
            "import_count": 1,
            "attach_count": 1,
            "duplicate_count": 0,
        }
        _write_json_atomic(receipt_path, receipt)
    summary = {
        "status": "attached", "import_result": "imported",
        "execution_id": execution_id,
        "execution_id_source": execution_source,
        "bundle_id": bundle_id,
        "result_status": manifest.get("status"),
        "health_ok": manifest.get("health_ok"),
        "checks_ok": manifest.get("checks_ok"),
        "checks_total": manifest.get("checks_total"),
        "imported": imported, "result": str(pack), "stored": str(stored),
        "report": str(report_path), "receipt": str(receipt_path),
        "result_sha256": result_sha256,
    }
    log(f"已导入离线结果：execution={execution_id} bundle={bundle_id} "
        f"status={summary['result_status']}")
    return summary

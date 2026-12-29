#!/usr/bin/env python3
"""VM-side runner for a Mango offline support-profile health bundle.

The bundle is self-contained: it carries the target rootfs, one support
profile, the small Mango module closure needed by profile health observation,
and an optional target setup script.  This runner is executed inside the Linux
VM as root, runs the profile checks, and writes a result tar.gz.

It is deliberately independent from the host's static analysis and normal
Agent flow.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path

sys.dont_write_bytecode = True

BUNDLE_SCHEMA = "mango-offline-bundle/1"
TASK_SCHEMA = "mango-offline-task/1"
RESULT_SCHEMA = "mango-offline-result/1"
RUNNER_VERSION = "mango-offline-runner/2"
MAX_TAR_TOTAL = 2 * 1024 * 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _safe_rel(name: str) -> str:
    text = str(name).replace("\\", "/")
    if text.startswith("/") or ".." in Path(text).parts:
        raise ValueError(f"unsafe relative path: {name}")
    return text


def _verify_bundle(bundle: Path) -> tuple[dict, dict]:
    manifest_path = bundle / "manifest.json"
    manifest = _load_json(manifest_path)
    if not isinstance(manifest, dict) or manifest.get("schema") != BUNDLE_SCHEMA:
        raise ValueError("bundle manifest schema mismatch")
    for entry in manifest.get("files") or []:
        name = _safe_rel(entry.get("name", ""))
        path = bundle / name
        if not path.is_file():
            raise ValueError(f"missing bundle file: {name}")
        if _sha256_path(path) != str(entry.get("sha256") or ""):
            raise ValueError(f"bundle file hash mismatch: {name}")
    task = _load_json(bundle / "task.json")
    if not isinstance(task, dict) or task.get("schema") != TASK_SCHEMA:
        raise ValueError("task.json is missing or has the wrong schema")
    if task.get("bundle_id") != manifest.get("bundle_id"):
        raise ValueError("task/manifest bundle_id mismatch")
    if not (bundle / str(task.get("profile_file") or "")).is_file():
        raise ValueError("bundle does not contain the declared profile file")
    rootfs_name = _safe_rel(task.get("rootfs_archive") or "")
    if not (bundle / rootfs_name).is_file():
        raise ValueError("bundle does not contain the rootfs archive")
    return manifest, task


def _safe_extract_rootfs(archive_path: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as archive:
        members = archive.getmembers()
        total = 0
        for member in members:
            name = member.name.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"unsafe rootfs member: {member.name}")
            total += max(0, member.size)
            if total > MAX_TAR_TOTAL:
                raise ValueError("rootfs archive expands beyond the size limit")
        # The rootfs legitimately contains device nodes and may contain
        # absolute symlinks.  We already reject traversal in member names;
        # the bundle is a trusted local artifact.  "fully_trusted" preserves
        # the old tarfile behaviour while still validating names above.
        try:
            archive.extractall(dest, filter="fully_trusted")
        except (TypeError, ValueError):
            archive.extractall(dest)


def _restore_executable_bits(rootfs: Path) -> int:
    """Repair harmless mode loss from archives created on Windows.

    ELF files and shebang scripts must be executable inside the chroot.  Some
    rootfs archives lose their POSIX mode bits (all files become 0666); this
    restores the executable bit without changing ownership or content.
    """
    changed = 0
    for base, _dirs, files in os.walk(rootfs):
        for name in files:
            path = Path(base) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                with path.open("rb") as stream:
                    head = stream.read(4)
                if head == b"\x7fELF" or head[:2] == b"#!":
                    mode = path.stat().st_mode
                    if not mode & 0o111:
                        path.chmod(mode | 0o111)
                        changed += 1
            except OSError:
                continue
    return changed


def _binfmt_name(arch) -> str:
    key = str(arch or "").lower()
    mapping = {
        "mips": "qemu-mips", "mips32": "qemu-mips", "mipsbe": "qemu-mips",
        "mipsel": "qemu-mipsel", "mipsle": "qemu-mipsel",
        "arm": "qemu-arm", "armel": "qemu-arm", "armeb": "qemu-armeb",
        "aarch64": "qemu-aarch64",
        "x86": "qemu-i386", "i386": "qemu-i386", "x86_64": "qemu-x86_64",
        "ppc": "qemu-ppc", "powerpc": "qemu-ppc",
    }
    return mapping.get(key, "")


def _ensure_standard_path() -> None:
    current = os.environ.get("PATH") or ""
    extra = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    pieces = [item for item in (current + ":" + extra).split(":") if item]
    seen = []
    for piece in pieces:
        if piece not in seen:
            seen.append(piece)
    os.environ["PATH"] = ":".join(seen)


def _doctor(task: dict) -> dict:
    qemu = _binfmt_name(task.get("arch"))
    static_qemu = ""
    if qemu:
        for candidate in (qemu, qemu + "-static", qemu + ".exe"):
            static_qemu = shutil.which(candidate) or static_qemu
    checks = [
        {"name": "python", "ok": sys.version_info >= (3, 10),
         "detail": platform.python_version()},
        {"name": "root", "ok": hasattr(os, "geteuid") and os.geteuid() == 0,
         "detail": "uid=0" if hasattr(os, "geteuid") and os.geteuid() == 0
         else "需要 root（chroot/mount/ip）"},
        {"name": "qemu-static", "ok": bool(static_qemu),
         "detail": static_qemu or (qemu or "unknown architecture")},
        {"name": "binfmt", "ok": bool(qemu and Path(
            f"/proc/sys/fs/binfmt_misc/{qemu}").is_file()),
         "detail": f"/proc/sys/fs/binfmt_misc/{qemu}" if qemu else "unknown architecture"},
        {"name": "mountpoint", "ok": bool(shutil.which("mountpoint")),
         "detail": shutil.which("mountpoint") or ""},
        {"name": "ip", "ok": bool(shutil.which("ip")),
         "detail": shutil.which("ip") or ""},
        {"name": "chroot", "ok": bool(shutil.which("chroot")),
         "detail": shutil.which("chroot") or ""},
    ]
    return {"ok": all(item["ok"] for item in checks), "checks": checks,
            "note": "离线运行需要 root、qemu-<arch>-static 和对应的 binfmt_misc 条目。"}


def _kill_pid_file(path: Path) -> None:
    try:
        pid = int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.kill(pid, sig)
        except OSError:
            return
        time.sleep(0.3)


def _umount_if_mounted(path: Path) -> None:
    if not path.exists():
        return
    subprocess.run(["umount", str(path)], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["umount", "-l", str(path)], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=False)


class _Log:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lines = []

    def __call__(self, message="", **kwargs):
        text = str(message)
        self.lines.append(text)
        print(text, **kwargs)
        self.path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")


def _package_result(out: Path, task: dict, task_sha: str, status: str,
                    health: dict | None, files: list[Path], work: Path,
                    logs: list[Path], log: _Log, *,
                    execution: dict | None = None) -> dict:
    staging = work / "result-staging"
    files_dir = staging / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    copied = []
    for source in files:
        name = source.name
        dest = files_dir / name
        shutil.copy2(source, dest)
        copied.append(dest)
    for source in logs:
        if source.is_file():
            dest = files_dir / source.name
            if dest.name not in {item.name for item in copied}:
                shutil.copy2(source, dest)
                copied.append(dest)
    (files_dir / "runner.log").write_text("\n".join(log.lines) + "\n", encoding="utf-8")
    copied.append(files_dir / "runner.log")
    manifest = {
        "schema": RESULT_SCHEMA,
        "kind": "offline-health-result",
        "bundle_id": task.get("bundle_id"),
        "run_id": task.get("run_id"),
        "profile": task.get("profile"),
        "task_sha256": task_sha,
        "status": status,
        "health_ok": (health or {}).get("health_ok"),
        "checks_ok": (health or {}).get("checks_ok"),
        "checks_total": (health or {}).get("checks_total"),
        "resource_count": (health or {}).get("resource_count"),
        "resource_consistent": (health or {}).get("resource_consistent"),
        "generated_at": time.time(),
        "runner_version": RUNNER_VERSION,
        "files": [{"name": f"files/{path.name}",
                   "sha256": _sha256_path(path), "size": path.stat().st_size}
                  for path in sorted(set(copied))],
    }
    if execution:
        manifest.update(execution)
    _write_json(staging / "manifest.json", manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    with tarfile.open(tmp, "w:gz") as archive:
        for path in sorted(staging.rglob("*")):
            arcname = path.relative_to(staging).as_posix()
            archive.add(path, arcname=arcname)
    os.replace(tmp, out)
    return manifest


def _run(args, bundle: Path, manifest: dict, task: dict, log: _Log) -> int:
    if not args.out:
        print("--out is required unless --doctor is used", file=sys.stderr)
        return 2
    out = Path(args.out).resolve()
    doctor = _doctor(task)
    if not doctor["ok"]:
        log("doctor failed: " + json.dumps(doctor, ensure_ascii=False))
        return 2
    listenv = dict(os.environ)
    listenv.update({str(key): str(value)
                    for key, value in (task.get("env") or {}).items()})
    os.environ.update(listenv)
    task_sha = _sha256_path(bundle / "task.json")
    # Every invocation is a distinct execution, even when it reuses the same
    # bundle and output path.  The host treats this id as the idempotency key
    # for attaching the returned result.
    execution_id = ("exec-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                    + "-" + uuid.uuid4().hex[:16])
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started_epoch = time.time()
    bundle_manifest_sha256 = _sha256_path(bundle / "manifest.json")
    work = Path(args.work).resolve() if args.work else Path(
        tempfile.mkdtemp(prefix="mango-offline-"))
    work.mkdir(parents=True, exist_ok=True)
    rootfs = work / "rootfs"
    result_dir = work / "result"
    result_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = work / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    setup_log = logs_dir / "setup.log"
    health = None
    status = "failed"
    files = []
    try:
        log(f"bundle: {bundle}")
        log(f"work: {work}")
        log("extracting rootfs ...")
        _safe_extract_rootfs(bundle / str(task["rootfs_archive"]), rootfs)
        fixed = _restore_executable_bits(rootfs)
        if fixed:
            log(f"restored executable bits on {fixed} ELF/shebang files")
        binary_rel = _safe_rel(task.get("binary") or "")
        for asset in task.get("assets") or []:
            source = bundle / _safe_rel(asset.get("bundle_path") or "")
            dest_rel = _safe_rel(asset.get("dest") or "")
            dest = rootfs / dest_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)
            log(f"asset: {dest_rel} <- {source.name}")
        env = dict(os.environ)
        env.update({
            "MANGO_ROOTFS": str(rootfs), "MANGO_WORK": str(work),
            "MANGO_BUNDLE": str(bundle), "MANGO_HOST": str(task.get("host") or ""),
            "MANGO_PORT": str(task.get("port") or 80),
        })
        setup_script = task.get("setup_script")
        if setup_script:
            setup_path = bundle / _safe_rel(setup_script)
            log(f"running setup: {setup_path.name}")
            with setup_log.open("wb") as stream:
                completed = subprocess.run(
                    ["/bin/sh", str(setup_path)], env=env, cwd=str(work),
                    stdout=stream, stderr=subprocess.STDOUT, check=False)
            log(f"setup exit={completed.returncode}")
            if completed.returncode != 0:
                status = "setup-failed"
                raise RuntimeError("target setup script failed")
        sys.path.insert(0, str(bundle / "runner"))
        from mango.observation import profile_health
        binary = rootfs / binary_rel
        log("running support-profile health observation ...")
        health = profile_health.run_for_folder(
            result_dir, profile=str(task["profile"]), binary=str(binary),
            rootfs=str(rootfs), arch=task.get("arch"), port=int(task.get("port") or 80),
            host=str(task.get("host") or "127.0.0.1"),
            bootstrap_path=task.get("bootstrap"), timeout=float(task.get("timeout") or 8.0),
            log=log)
        status = str(health.get("status") or "failed")
        for name in ("health.json", "health.md", "health.html",
                     "dynamic-report.html", "dynamic-report.json"):
            path = result_dir / name
            if path.is_file():
                files.append(path)
        log(f"health status={status} checks={health.get('checks_ok')}/"
            f"{health.get('checks_total')}")
    except Exception as exc:                                # noqa: BLE001
        log(f"offline run failed: {type(exc).__name__}: {exc}")
    finally:
        _kill_pid_file(work / "cfmd.pid")
        _umount_if_mounted(rootfs / "proc")
        _umount_if_mounted(rootfs / "sys")
        service_log = result_dir / "health-service.log"
        if service_log.is_file():
            files.append(service_log)
        try:
            manifest_result = _package_result(
                out, task, task_sha, status, health, files, work,
                [setup_log, logs_dir / "setup.log", work / "cfmd.log"], log,
                execution={
                    "execution_id": execution_id,
                    "bundle_manifest_sha256": bundle_manifest_sha256,
                    "started_at": started_at,
                    "started_epoch": started_epoch,
                    "finished_at": datetime.now().astimezone().isoformat(
                        timespec="seconds"),
                })
            log(f"result written: {out}")
            print(json.dumps({
                "status": status, "bundle_id": task.get("bundle_id"),
                "execution_id": manifest_result.get("execution_id"),
                "result": str(out), "health_ok": manifest_result.get("health_ok"),
                "checks_ok": manifest_result.get("checks_ok"),
                "checks_total": manifest_result.get("checks_total"),
            }, ensure_ascii=False))
        except Exception as exc:                            # noqa: BLE001
            log(f"could not package result: {type(exc).__name__}: {exc}")
            raise
        if not args.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Mango offline health runner")
    parser.add_argument("--bundle", default=".")
    parser.add_argument("--doctor", action="store_true")
    parser.add_argument("--out", help="result tar.gz path")
    parser.add_argument("--work", help="work directory (default temporary)")
    parser.add_argument("--keep-work", action="store_true")
    args = parser.parse_args(argv)
    _ensure_standard_path()
    bundle = Path(args.bundle).resolve()
    try:
        manifest, task = _verify_bundle(bundle)
    except Exception as exc:                                # noqa: BLE001
        print(f"invalid bundle: {exc}", file=sys.stderr)
        return 2
    if args.doctor:
        result = _doctor(task)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    if not args.out:
        print("--out is required unless --doctor is used", file=sys.stderr)
        return 2
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        print("offline run requires root (chroot/mount/ip)", file=sys.stderr)
        return 2
    log = _Log(Path(tempfile.mkdtemp(prefix="mango-runner-log-")) / "runner.log")
    try:
        return _run(args, bundle, manifest, task, log)
    except Exception as exc:                                # noqa: BLE001
        print(f"runner error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

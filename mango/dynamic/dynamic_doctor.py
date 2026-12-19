"""Read-only readiness checks for a terminal/UI 'run dynamic' button.

The page/terminal layer can call this before enabling dynamic execution.  It
does not start or mutate the target and does not change any verdict.  It only
reports whether the existing Study, binary, rootfs, qemu runtime and queue are
usable; vendor-specific daemons still need an environment adapter.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from mango.dynamic import dynamic_runner

SCHEMA = "mango-dynamic-doctor/1"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _queue_count(report: dict) -> int:
    queue = report.get("dynamic_queue") or []
    return sum(1 for item in queue if isinstance(item, dict)
               and isinstance(item.get("chain_index"), int))


def _has_real_endpoint(report: dict) -> bool:
    for item in report.get("endpoints") or []:
        if not isinstance(item, dict):
            continue
        ep = str(item.get("endpoint") or "")
        if ep.startswith("/") and "(" not in ep:
            return True
    return False


def check_for_folder(folder, *, binary=None, rootfs=None, arch=None,
                     host=None, port=None, bootstrap_path=None,
                     config: dict | None = None) -> dict:
    """Return JSON-serializable readiness state (never starts the service)."""
    folder = Path(folder)
    config = config or {}
    checks: list[dict] = []
    suggestions: list[str] = []

    def add(check_id: str, ok: bool, detail: str, *, required: bool = True,
            suggestion: str = "") -> None:
        checks.append({"id": check_id, "ok": bool(ok), "required": bool(required),
                       "detail": detail})
        if not ok and suggestion:
            suggestions.append(suggestion)

    report_path = folder / "report.json"
    report: dict = {}
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            add("report", True, str(report_path))
        except (OSError, ValueError) as exc:
            add("report", False, f"report.json 无法读取：{exc}",
                suggestion="重新生成静态 Study 报告")
    else:
        add("report", False, "缺少 report.json", suggestion="先完成静态分析")

    queue_count = _queue_count(report)
    if report:
        add("dynamic_queue", queue_count > 0,
            f"{queue_count} 条带 chain_index 的动态候选链",
            suggestion="静态没有 source→sink 外部输入链，无法动态验证；"
                       "先检查静态链结果")
    add("endpoint_mapping", _has_real_endpoint(report),
        "存在真实 endpoint 映射" if _has_real_endpoint(report)
        else "没有明确的 HTTP endpoint（默认猜路径可能到不了 handler）",
        required=False,
        suggestion="先运行 endpoint-discover --scan ... --apply，或确认默认端点"
                   "与实际固件一致")

    binary_value = binary or report.get("binary")
    binary_path = Path(str(binary_value)).expanduser() if binary_value else None
    binary_ok = bool(binary_path and binary_path.is_file())
    add("binary", binary_ok,
        str(binary_path) if binary_ok else f"目标二进制不存在：{binary_path or '未指定'}",
        suggestion="用 --binary 指向 VM/容器内实际存在的目标 ELF")
    if binary_ok and report.get("binary_sha256"):
        actual = _sha256(binary_path)
        same = actual.lower() == str(report["binary_sha256"]).lower()
        add("binary_sha256", same, "与静态报告一致" if same else "与静态报告不一致",
            suggestion="确认没换错二进制；只有明确要重打旧报告时才考虑 --allow-stale")

    arch_value = str(arch or (report.get("arch") if isinstance(report, dict) else "") or "")
    if not arch_value and binary_ok:
        arch_value = dynamic_runner.guess_arch(str(binary_path))
    arch_ok = bool(arch_value) and arch_value.lower() in dynamic_runner.ARCH_QEMU
    add("arch", arch_ok, arch_value or "无法从 ELF 读出架构",
        suggestion="用 --arch 指定（如 armel/mipsel/aarch64）")

    rootfs_value = rootfs or config.get("dyn_rootfs")
    if not rootfs_value and binary_ok:
        try:
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(binary_path)
            if located:
                rootfs_value = str(located)
        except Exception:                                   # noqa: BLE001
            pass
    rootfs_ok = bool(rootfs_value) and Path(str(rootfs_value)).is_dir()
    add("rootfs", rootfs_ok, str(rootfs_value) if rootfs_ok else "未找到 rootfs",
        suggestion="用 --rootfs 指定固件解包后的 rootfs 目录")

    host_value = host or config.get("dyn_host") or "127.0.0.1"
    port_value = int(port or config.get("dyn_port") or 80)
    bootstrap_value = (bootstrap_path if bootstrap_path is not None
                       else config.get("dyn_bootstrap"))
    add("target_address", True, f"{host_value}:{port_value}",
        suggestion="")
    add("bootstrap", bool(bootstrap_value),
        str(bootstrap_value) if bootstrap_value else "未设置 bootstrap 页面",
        required=False,
        suggestion="若固件需要先访问 /main.html 等页面获取 Cookie，用 --bootstrap 指定")

    runtime_label = ""
    if arch_ok and rootfs_ok and binary_ok:
        try:
            runtime = dynamic_runner.find_runtime(arch_value, str(rootfs_value), str(binary_path))
        except Exception as exc:                           # noqa: BLE001
            runtime = None
            runtime_detail = f"检查运行时失败：{exc}"
        else:
            runtime_detail = (runtime or {}).get("label") or "没有可用运行时"
            runtime_label = (runtime or {}).get("label") or ""
        add("runtime", bool(runtime), runtime_detail,
            suggestion="安装 qemu-user-static；Linux 下可尝试 sudo + chroot，"
                       "或确认 rootfs/arch 与二进制一致")
    else:
        add("runtime", False, "前置条件不足，未检查运行时",
            suggestion="先修复 report/binary/arch/rootfs 状态")

    if not sys.platform.startswith("linux"):
        add("host_platform", False, f"当前平台 {sys.platform} 不能直接 chroot/qemu",
            suggestion="在 Linux 虚拟机或 WSL2 中运行 dyn；本检查可在宿主上做前置校验")

    ready = all(item["ok"] for item in checks if item["required"])
    next_command: list[str] = []
    if ready:
        next_command = [
            sys.executable, "-X", "utf8", "agent.py", "dyn", str(folder),
            "--binary", str(binary_path), "--rootfs", str(rootfs_value),
            "--arch", arch_value, "--host", str(host_value),
            "--port", str(port_value), "--one-shot",
        ]
        if bootstrap_value:
            next_command += ["--bootstrap", str(bootstrap_value)]
    return {
        "schema": SCHEMA,
        "study": str(folder.resolve()),
        "function": report.get("function") or report.get("name") or "",
        "binary": str(binary_path) if binary_path else "",
        "rootfs": str(rootfs_value or ""),
        "arch": arch_value,
        "host": host_value,
        "port": port_value,
        "bootstrap": bootstrap_value or "",
        "runtime": runtime_label,
        "dynamic_queue": queue_count,
        "ready": bool(ready),
        "checks": checks,
        "suggestions": suggestions,
        "next_command": next_command,
    }


__all__ = ["SCHEMA", "check_for_folder"]

"""VirtualBox guest-control transport for Mango offline observation bundles.

The host packs a bundle, copies it into a Linux VM, runs the bundle's own
``run.sh`` as root, retrieves the result, and imports it.  Credentials are
read from an environment variable named by the config, never stored here.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from mango.observation import offline

DEFAULT_VBOXMANAGE = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
RETRYABLE = ("error starting guest session", "verr_duplicate",
             "current status is: starting", "starting")


def _load_config(path) -> dict:
    path = Path(path)
    config = json.loads(path.read_text(encoding="utf-8-sig"))
    if str(config.get("driver") or "virtualbox").lower() not in (
            "virtualbox", "vbox"):
        raise ValueError("offline_vm 目前只支持 VirtualBox guestcontrol")
    password_env = config.get("password_env") or "MANGO_VM_PASS"
    password = os.environ.get(password_env, "")
    if not password:
        raise ValueError(f"没有设置 VM 密码环境变量 {password_env}")
    vboxmanage = (config.get("vboxmanage") or os.environ.get("VBOXMANAGE")
                  or shutil.which("VBoxManage") or shutil.which("VBoxManage.exe")
                  or (DEFAULT_VBOXMANAGE if Path(DEFAULT_VBOXMANAGE).is_file() else ""))
    if not vboxmanage or not Path(vboxmanage).is_file():
        raise ValueError("找不到 VBoxManage；请在配置里设置 vboxmanage")
    root_command = config.get("root_command") or ["sudo", "-n"]
    if isinstance(root_command, str):
        root_command = shlex.split(root_command)
    root_command = [str(item) for item in root_command]
    config.update({
        "vboxmanage": str(vboxmanage), "password": password,
        "password_env": password_env,
        "vm": str(config.get("vm") or ""),
        "guest_user": str(config.get("guest_user") or "vboxuser"),
        "guest_tempdir": str(config.get("guest_tempdir") or "/tmp"),
        "root_command": root_command,
        "session_delay_seconds": float(config.get("session_delay_seconds") or 15),
        "timeout_seconds": float(config.get("timeout_seconds") or 300),
    })
    if not config["vm"]:
        raise ValueError("VM 配置缺少 vm")
    return config


class _Guest:
    def __init__(self, config: dict, log):
        self.config = config
        self.log = log
        self.last_call = 0.0

    def _base(self) -> list[str]:
        return [self.config["vboxmanage"], "guestcontrol", self.config["vm"]]

    def _credentials(self) -> list[str]:
        return ["--username", self.config["guest_user"],
                "--password", self.config["password"]]

    def _wait_session(self) -> None:
        delay = self.config.get("session_delay_seconds") or 0
        if self.last_call and delay:
            remaining = delay - (time.time() - self.last_call)
            if remaining > 0:
                time.sleep(remaining)

    def call(self, tail: list[str], label: str) -> subprocess.CompletedProcess:
        retries = 3
        last = None
        for attempt in range(1, retries + 1):
            self._wait_session()
            command = self._base() + tail
            try:
                completed = subprocess.run(
                    command, capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=self.config["timeout_seconds"])
            except subprocess.TimeoutExpired as exc:
                last = f"timeout: {exc}"
                self.log(f"[vm] {label} 超时，重试 {attempt}/{retries}")
                self.last_call = time.time()
                time.sleep(5)
                continue
            self.last_call = time.time()
            if completed.returncode == 0:
                return completed
            text = ((completed.stdout or "") + "\n" +
                    (completed.stderr or "")).lower()
            last = ((completed.stdout or "") + "\n" + (completed.stderr or ""))
            retryable = any(token in text for token in RETRYABLE)
            self.log(f"[vm] {label} 失败（退出 {completed.returncode}）"
                     f"{'，重试' if retryable and attempt < retries else ''}")
            if not retryable:
                break
        raise RuntimeError(f"{label} 失败：{str(last or '').strip()[:2000]}")


def auto_roundtrip(run_dir, *, profile_name: str = "auto", binary: str | None = None,
                   rootfs: str | None = None, rootfs_tar: str | None = None,
                   host: str | None = None, port: int | None = None,
                   bootstrap: str | None = None, output: str | None = None,
                   run_id: str | None = None, vm_config: str | None = None,
                   result_path: str | None = None, log=print) -> dict:
    run_dir = Path(run_dir)
    if not vm_config:
        default = Path(__file__).resolve().parents[2] / "data" / "offline-vm.json"
        if default.is_file():
            vm_config = str(default)
    if not vm_config:
        raise ValueError("offline auto 需要 --vm-config（或 data/offline-vm.json）")
    config = _load_config(vm_config)
    packed = offline.pack_bundle(
        run_dir, profile_name=profile_name, binary=binary, rootfs=rootfs,
        rootfs_tar=rootfs_tar, host=host, port=port, bootstrap=bootstrap,
        output=output, run_id=run_id, log=log)
    bundle_id = packed["bundle_id"]
    bundle_path = Path(packed["bundle"]).resolve()
    tempdir = config["guest_tempdir"].rstrip("/") or ""
    guest_bundle = f"{tempdir}/{bundle_id}.tar.gz"
    guest_work = f"{tempdir}/{bundle_id}-work"
    guest_runner_work = f"{tempdir}/{bundle_id}-runwork"
    guest_result = f"{tempdir}/{bundle_id}-result.tar.gz"
    guest = _Guest(config, log)
    log(f"[vm] 上传 bundle {bundle_path.name} …")
    guest.call(["copyto"] + guest._credentials() + [str(bundle_path), guest_bundle],
               "upload bundle")
    root = shlex.join(config["root_command"]) if config["root_command"] else ""
    command = " ".join([
        "set -eu;",
        f"rm -rf {shlex.quote(guest_work)};",
        f"mkdir -p {shlex.quote(guest_work)};",
        f"tar -xzf {shlex.quote(guest_bundle)} --strip-components=1 -C {shlex.quote(guest_work)};",
        f"cd {shlex.quote(guest_work)};",
        f"{root} ./run.sh --doctor;",
        f"{root} ./run.sh --work {shlex.quote(guest_runner_work)} "
        f"--out {shlex.quote(guest_result)};",
    ])
    log("[vm] 在 VM 内执行离线观察 …")
    started = time.time()
    guest.call(["run"] + guest._credentials() + [
        "--wait-stdout", "--wait-stderr",
        "--timeout", str(int(config["timeout_seconds"] * 1000)),
        "--exe", "/bin/sh", "--", "-c", command,
    ], "run offline bundle")
    host_tmp = None
    if result_path:
        host_result = Path(result_path).resolve()
        host_result.parent.mkdir(parents=True, exist_ok=True)
    else:
        handle, name = tempfile.mkstemp(prefix="mango-offline-result-", suffix=".tar.gz")
        os.close(handle)
        host_result = Path(name)
        host_tmp = host_result
    try:
        log(f"[vm] 取回结果（{time.time() - started:.1f}s）…")
        guest.call(["copyfrom"] + guest._credentials() + [guest_result, str(host_result)],
                   "download result")
        attached = offline.attach_result(run_dir, host_result, log=log)
    finally:
        if host_tmp is not None:
            try:
                host_tmp.unlink()
            except OSError:
                pass
    return {
        "status": "attached", "bundle_id": bundle_id,
        "bundle": str(bundle_path), "result": str(host_result),
        "attach": attached,
        "elapsed_seconds": round(time.time() - started, 1),
    }

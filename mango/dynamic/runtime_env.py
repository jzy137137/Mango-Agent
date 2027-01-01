"""Automated runtime prerequisite setup for rehosted Linux firmware.

First slice: host-address/br0 setup, stale qemu-httpd conflict cleanup, and
the AC15/Tenda ``cfmd`` + ``libnvram_shim.so`` dependency.
"""
from __future__ import annotations

import os
import re
import signal
import shutil
import socket as socketlib
import stat
import subprocess
import time
from pathlib import Path

SCHEMA = "mango-runtime-env/1"
_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)


class RuntimeEnvError(RuntimeError):
    pass


def _is_socket(path: Path) -> bool:
    try:
        return stat.S_ISSOCK(path.stat().st_mode)
    except OSError:
        return False


def detect_requirements(rootfs) -> list[dict]:
    """Return deterministic pre-service requirements detected from files."""
    root = Path(rootfs)
    reqs: list[dict] = []
    if (root / "bin/cfmd").is_file():
        preload = bool((root / "lib/libnvram_shim.so").is_file())
        req = {"id": "cfmd", "path": "/bin/cfmd",
               "wait_socket": "/var/cfm_socket",
               "preload": "/lib/libnvram_shim.so" if preload else None}
        reqs.append(req)
    return reqs


def _proc_cmdline(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(
            "utf-8", "replace").strip()
    except OSError:
        return ""


def parse_ss_listener_pids(text: str) -> list[int]:
    return sorted({int(x) for x in re.findall(r"pid=(\d+)", text or "")})


def listener_pids(port: int) -> list[int]:
    """Return PIDs listening on TCP ``port`` using ss (best effort)."""
    try:
        proc = subprocess.run(
            ["ss", "-ltnpH", f"sport = :{int(port)}"],
            capture_output=True, text=True, timeout=5)
    except Exception:                                      # noqa: BLE001
        return []
    return parse_ss_listener_pids(proc.stdout or "")


def clear_stale_qemu_httpd(port: int, log=print) -> list[int]:
    """Kill listeners on ``port`` whose command is a qemu-run httpd only."""
    killed = []
    for pid in listener_pids(port):
        cmd = _proc_cmdline(pid)
        if "qemu" in cmd.lower() and "httpd" in cmd.lower():
            try:
                os.kill(pid, signal.SIGTERM)
                killed.append(pid)
                log(f"[runtime-env] killed stale qemu httpd pid={pid}")
            except OSError:
                pass
    if killed:
        time.sleep(1.0)
        for pid in killed:
            try:
                os.kill(pid, 0)
            except OSError:
                continue
            try:
                os.kill(pid, _SIGKILL)
            except OSError:
                pass
    return killed


def _run(cmd, *, timeout=15):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def ensure_host_address(host: str, log=print) -> bool:
    """Make non-loopback rehost ``host`` a local address (e.g. br0)."""
    host = str(host or "")
    if not host or host in ("127.0.0.1", "localhost", "::1"):
        return False
    try:
        out = _run(["ip", "-o", "-4", "addr", "show"]).stdout or ""
        if re.search(r"\s" + re.escape(host) + r"/", out):
            return False
    except Exception:                                      # noqa: BLE001
        return False
    iface = "br0" if host.startswith("192.168.0.") else "mango0"
    try:
        if _run(["ip", "link", "show", iface]).returncode != 0:
            _run(["ip", "link", "add", iface, "type", "dummy"])
        _run(["ip", "addr", "add", f"{host}/24", "dev", iface])
        _run(["ip", "link", "set", iface, "up"])
        log(f"[runtime-env] configured {host}/24 on {iface}")
        return True
    except Exception as exc:                               # noqa: BLE001
        log(f"[runtime-env] host address setup failed: {exc!r}")
        return False


def ensure_multicast_route(interface: str = "br0", log=print) -> bool:
    """DIR816L UPnP SSDP needs a multicast route; add it if absent."""
    try:
        routes = _run(["ip", "-o", "route", "show"]).stdout or ""
        if "224.0.0.0/4" in routes and f"dev {interface}" in routes:
            return False
        result = _run(["ip", "route", "replace", "224.0.0.0/4", "dev", interface])
        if getattr(result, "returncode", 1) == 0:
            log(f"[runtime-env] multicast route 224.0.0.0/4 -> {interface}")
            return True
    except Exception:                                      # noqa: BLE001
        pass
    return False


def _mount_capable() -> bool:
    return (os.name == "posix" and hasattr(os, "geteuid")
            and os.geteuid() == 0 and bool(shutil.which("mount")))


def ensure_proc_mounts(rootfs, log=print) -> None:
    """Mount proc/sys inside rootfs when not already mounted (Linux root)."""
    if not _mount_capable():
        return
    root = Path(rootfs)
    for rel, cmd in (("proc", ["mount", "-t", "proc", "proc", str(root / "proc")]),
                     ("sys", ["mount", "--bind", "/sys", str(root / "sys")])):
        target = root / rel
        if not target.exists():
            try:
                target.mkdir(parents=True, exist_ok=True)
            except OSError:
                continue
        if target.exists() and not os.path.ismount(target):
            try:
                _run(cmd, timeout=10)
                log(f"[runtime-env] mounted {rel} -> {target}")
            except Exception:                              # noqa: BLE001
                pass


def ensure_runtime_dirs(rootfs, *, log=print) -> list[str]:
    """Create standard runtime directories expected by OpenWrt init scripts."""
    root = Path(rootfs)
    created = []
    for rel in ("tmp", "var/lock", "var/run", "var/run/ubus", "dev",
                "tmp/lock", "tmp/run", "tmp/run/ubus"):
        target = root / rel
        if target.exists():
            continue
        try:
            target.mkdir(parents=True, exist_ok=True)
        except OSError:
            continue
        created.append(rel)
        log(f"[runtime-env] created {rel} -> {target}")
    return created


def ensure_device_mounts(rootfs, log=print, *,
                         devices=("null", "zero", "urandom", "random",
                                  "console")) -> list[str]:
    """Bind core host character devices into an otherwise empty rootfs /dev."""
    if not _mount_capable():
        return []
    root = Path(rootfs)
    mounted = []
    for name in devices:
        source = Path("/dev") / name
        target = root / "dev" / name
        if not source.exists():
            continue
        if target.is_symlink() or (target.exists() and not target.is_file()):
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                target.touch()
            if os.path.ismount(target):
                continue
            _run(["mount", "--bind", str(source), str(target)], timeout=10)
        except Exception:                                      # noqa: BLE001
            continue
        mounted.append(name)
        log(f"[runtime-env] bound /dev/{name} -> {target}")
    return mounted


def release_device_mounts(rootfs, log=print, *,
                          devices=("null", "zero", "urandom", "random",
                                   "console")) -> list[str]:
    """Lazily unmount device binds created by :func:`ensure_device_mounts`."""
    if not _mount_capable() or not shutil.which("umount"):
        return []
    root = Path(rootfs)
    released = []
    for name in devices:
        target = root / "dev" / name
        try:
            if target.exists() and os.path.ismount(target):
                result = _run(["umount", "-l", str(target)], timeout=15)
                if result.returncode == 0:
                    released.append(name)
                    log(f"[runtime-env] released /dev/{name} <- {target}")
        except Exception:                                      # noqa: BLE001
            continue
    return released


def release_proc_mounts(rootfs, log=print) -> list[str]:
    """Lazily unmount proc/sys inside rootfs before snapshot rollback/cleanup."""
    if not _mount_capable() or not shutil.which("umount"):
        return []
    root = Path(rootfs)
    released = []
    for rel in ("proc", "sys"):
        target = root / rel
        if not target.exists() or not os.path.ismount(target):
            continue
        try:
            result = _run(["umount", "-l", str(target)], timeout=15)
            if result.returncode == 0:
                released.append(rel)
                log(f"[runtime-env] released {rel} <- {target}")
        except Exception:                                  # noqa: BLE001
            pass
    return released


def qemu_env(rootfs, base: dict | None = None) -> dict:
    env = dict(base if base is not None else os.environ)
    if (Path(rootfs) / "lib/libnvram_shim.so").is_file():
        env["QEMU_SET_ENV"] = "LD_PRELOAD=/lib/libnvram_shim.so"
    return env


def start_cfmd(rootfs, *, timeout: float = 20.0, settle: float = 1.5,
               log=print):
    """Start cfmd with nvram preload and wait for /var/cfm_socket.

    Returns ``(proc, log_path)``. ``proc`` is an arm-binfmt/qemu process and
    must be terminated by the caller with :func:`stop_process`.
    """
    root = Path(rootfs)
    binary = root / "bin/cfmd"
    if not binary.is_file():
        return None, None
    sock = root / "var/cfm_socket"
    try:
        sock.unlink()
    except OSError:
        pass
    log_path = root / "tmp/mango_cfmd_auto.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    env = qemu_env(root)
    with log_path.open("wb") as stream:
        proc = subprocess.Popen(
            ["chroot", str(root), "/bin/cfmd"], stdin=subprocess.DEVNULL,
            stdout=stream, stderr=subprocess.STDOUT, env=env,
            start_new_session=True)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _is_socket(sock):
            log(f"[runtime-env] cfmd ready pid={proc.pid}")
            if settle > 0:
                time.sleep(settle)
            return proc, log_path
        if proc.poll() is not None:
            raise RuntimeEnvError(f"cfmd exited rc={proc.returncode} before socket")
        time.sleep(0.25)
    stop_process(proc)
    raise RuntimeEnvError(f"cfmd socket did not appear: {sock}")


def stop_process(proc) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=3)
    except Exception:                                      # noqa: BLE001
        try:
            os.killpg(os.getpgid(proc.pid), _SIGKILL)
        except Exception:                                  # noqa: BLE001
            pass

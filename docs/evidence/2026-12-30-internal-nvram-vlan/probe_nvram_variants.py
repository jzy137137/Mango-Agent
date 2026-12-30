"""Run each internal-NVRAM variant against real cfmd/httpd in qemu-user."""
import json
import os
import signal
import socket
import subprocess
import time
from pathlib import Path

BASE = Path("/home/vboxuser/firmagent-nvram-variants")
ROOTFS = BASE / "rootfs"
VARIANTS = [
    "base_plus_misc",
    "base_plus_macs",
    "base_plus_default_nvram",
    "base_plus_mes",
    "base_plus_redirect",
    "base_plus_macs_default",
    "base_plus_misc_no_macs",
    "vlan1_value_misc",
]
SUMMARY = Path("/tmp/nvram-probe-summary.json")
PASSWORD = os.environ.get("NVPROBE_SUDO_PASSWORD", "")


def sudo(argv, check=False):
    return subprocess.run(
        ["sudo", "-S", "-p", ""] + [str(item) for item in argv],
        input=(PASSWORD + "\n").encode(), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=check)


def start_service(log_path, binary):
    handle = log_path.open("wb")
    proc = subprocess.Popen(
        ["sudo", "-S", "-p", "", "env",
         "QEMU_SET_ENV=LD_PRELOAD=/lib/libnvram_shim.so",
         "chroot", str(ROOTFS), "/qemu-arm-static", binary],
        stdin=subprocess.PIPE, stdout=handle, stderr=subprocess.STDOUT,
        start_new_session=True)
    proc.stdin.write((PASSWORD + "\n").encode())
    proc.stdin.close()
    return proc, handle


def kill_proc(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass


def port_open():
    try:
        with socket.create_connection(("192.168.0.1", 80), timeout=0.4):
            return True
    except OSError:
        return False


def tail_text(path, limit=200000):
    if not path.is_file():
        return ""
    size = path.stat().st_size
    with path.open("rb") as stream:
        if size > limit:
            stream.seek(size - limit)
        return stream.read().decode("latin-1", "replace")


summary = {"schema": "mango-nvram-variant-probe/1", "variants": {}}
started = time.monotonic()
for name in VARIANTS:
    sudo(["pkill", "-9", "-f", "qemu-arm-static"])
    time.sleep(0.8)
    source = Path("/tmp/nvram-variants") / f"{name}.bin"
    if not source.is_file():
        summary["variants"][name] = {"error": "variant file missing"}
        continue
    sudo(["cp", str(source), str(ROOTFS / "dev/nvram")])
    socket_path = ROOTFS / "var/cfm_socket"
    try:
        socket_path.unlink()
    except OSError:
        pass
    cfmd_log = Path(f"/tmp/nvram-probe-{name}-cfmd.log")
    httpd_log = Path(f"/tmp/nvram-probe-{name}-httpd.log")
    cfmd, cfmd_handle = start_service(cfmd_log, "/bin/cfmd")
    socket_seen = False
    for _ in range(50):
        if socket_path.exists():
            socket_seen = True
            break
        time.sleep(0.2)
    segv_seen = False
    stable_deadline = time.monotonic() + 3.0
    while time.monotonic() < stable_deadline:
        if "segv signals" in tail_text(cfmd_log):
            segv_seen = True
            break
        if cfmd.poll() is not None:
            break
        time.sleep(0.1)
    cfmd_alive = cfmd.poll() is None
    cfmd_text = tail_text(cfmd_log)
    segv_count = cfmd_text.count("segv signals")
    if segv_seen:
        kill_proc(cfmd)
        summary["variants"][name] = {
            "socket_seen": socket_seen,
            "cfmd_segv_seen": True,
            "cfmd_stable_3s": False,
            "cfmd_segv_count_in_tail": segv_count,
            "cfmd_log_tail": cfmd_text[-300:],
            "httpd_listening_80": False,
            "httpd_not_started_because_cfmd_unstable": True,
        }
        cfmd_handle.close()
        sudo(["pkill", "-9", "-f", "qemu-arm-static"])
        time.sleep(1.0)
        print(name, json.dumps(summary["variants"][name], ensure_ascii=True),
              flush=True)
        continue
    httpd, httpd_handle = start_service(httpd_log, "/bin/httpd")
    httpd_alive_at_end = False
    listening = False
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if port_open():
            listening = True
            break
        if httpd.poll() is not None:
            break
        time.sleep(0.3)
    httpd_alive_at_end = httpd.poll() is None
    httpd_text = tail_text(httpd_log)
    summary["variants"][name] = {
        "socket_seen": socket_seen,
        "cfmd_segv_seen": False,
        "cfmd_stable_3s": bool(cfmd_alive),
        "cfmd_segv_count_in_tail": 0,
        "cfmd_log_tail": cfmd_text[-600:],
        "httpd_listening_80": listening,
        "httpd_alive": httpd_alive_at_end,
        "httpd_log_tail": httpd_text[-1200:],
    }
    kill_proc(httpd)
    kill_proc(cfmd)
    httpd_handle.close()
    cfmd_handle.close()
    sudo(["pkill", "-9", "-f", "qemu-arm-static"])
    time.sleep(1.0)
    print(name, json.dumps(summary["variants"][name], ensure_ascii=True)[:500],
          flush=True)

summary["elapsed_s"] = round(time.monotonic() - started, 1)
summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                   encoding="utf-8")
print(json.dumps(summary, ensure_ascii=True, indent=2))

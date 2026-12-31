#!/usr/bin/env python3
"""Controlled reproduction matrix for the TEW818 /restartWPSAutoPIN.cgi crash.

Run as root on the VM.  Each case starts a fresh httpd via the accepted
adapter, sends one crafted request, then probes health with an authenticated
GET /lan.asp.  This is a manual confirmation harness; it does not modify
Mango dynamic verdicts.
"""
import base64
import json
import os
import subprocess
import socket
import time
from pathlib import Path

ROOTFS = "/home/vboxuser/tew818-run-rootfs"
ADAPTER = "/tmp/tew818-accepted-adapter.json"
REPO = "/home/vboxuser/mango-agent"
AUTH = "Basic " + base64.b64encode(b"admin:admin").decode()

CASES = [
    ("A_correct_param_POST", "POST", "/restartWPSAutoPIN.cgi", b"WPSTimeout=1", True),
    ("B_wrong_param_POST", "POST", "/restartWPSAutoPIN.cgi", b"input=1", True),
    ("C_empty_body_POST", "POST", "/restartWPSAutoPIN.cgi", b"", True),
    ("D_correct_param_GET", "GET", "/restartWPSAutoPIN.cgi?WPSTimeout=1", b"", True),
    ("E_no_param_GET", "GET", "/restartWPSAutoPIN.cgi", b"", True),
    ("F_wrong_param_POST_unauth", "POST", "/restartWPSAutoPIN.cgi", b"input=1", False),
    ("G_empty_body_POST_unauth", "POST", "/restartWPSAutoPIN.cgi", b"", False),
    ("H_correct_param_POST_unauth", "POST", "/restartWPSAutoPIN.cgi", b"WPSTimeout=1", False),
]


def sh(cmd, timeout=120):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def cleanup():
    sh("fuser -k 80/tcp 2>/dev/null || true")
    sh("ip link del br0 2>/dev/null || true")
    sh("umount -l " + ROOTFS + "/proc 2>/dev/null || true")
    sh("umount -l " + ROOTFS + "/sys 2>/dev/null || true")
    sh("rm -rf " + ROOTFS + ".snapshot")
    time.sleep(0.3)


def start_server():
    cleanup()
    result_path = "/tmp/tew818-probe-adapter-result.json"
    try:
        os.unlink(result_path)
    except OSError:
        pass
    before = set(Path("/tmp").glob("adapter-proc-*.log"))
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        ["python3", "-B", "-m", "mango.dynamic.adapter_executor",
         "--rootfs", ROOTFS, "--adapter", ADAPTER, "--snapshot",
         "--timeout", "30", "--result", result_path],
        capture_output=True, text=True, timeout=120, env=env)
    new_logs = sorted(set(Path("/tmp").glob("adapter-proc-*.log")) - before)
    result = {}
    try:
        result = json.loads(Path(result_path).read_text())
    except Exception:
        pass
    return result, new_logs, proc


def request(path, method="GET", body=b"", auth=True, timeout=5.0):
    headers = [
        f"{method} {path} HTTP/1.0",
        "Host: 192.168.10.1",
        "Connection: close",
    ]
    if auth:
        headers.append("Authorization: " + AUTH)
    if method == "POST":
        headers.append("Content-Type: application/x-www-form-urlencoded")
        headers.append(f"Content-Length: {len(body)}")
    raw = ("\r\n".join(headers) + "\r\n\r\n").encode() + body
    started = time.time()
    data = b""
    error = ""
    try:
        sock = socket.create_connection(("192.168.10.1", 80), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(raw)
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
    return {
        "elapsed": round(time.time() - started, 2),
        "bytes": len(data),
        "first": data[:160].decode("latin-1", "replace"),
        "error": error,
    }


def health():
    return request("/lan.asp", "GET", b"", auth=True, timeout=3.0)


def main():
    observations = []
    for name, method, path, body, auth in CASES:
        result, logs, proc = start_server()
        status = result.get("status")
        case = {"case": name, "method": method, "path": path,
                "body": body.decode("latin-1"), "auth": auth,
                "server_status": status,
                "adapter_stdout_tail": (proc.stdout or "")[-500:]}
        if status != "accepted":
            case["error"] = "server did not start"
            logs_text = "\n".join(
                p.read_text(errors="replace")[-500:] for p in logs)
            case["process_logs"] = logs_text[-1200:]
            observations.append(case)
            cleanup()
            continue
        control = health()
        case["control"] = control
        response = request(path, method, body, auth=auth)
        case["response"] = response
        time.sleep(1.0)
        case["health_after"] = health()
        case["socket_after"] = "connect" if _port_open() else "refused"
        # Read process logs spawned by this attempt.
        log_texts = []
        for p in logs:
            try:
                log_texts.append(p.read_text(encoding="utf-8", errors="replace")[-1200:])
            except OSError:
                pass
        case["process_logs"] = "\n---\n".join(log_texts)[-2000:]
        observations.append(case)
        cleanup()
    print(json.dumps(observations, ensure_ascii=False, indent=2))


def _port_open():
    try:
        s = socket.create_connection(("192.168.10.1", 80), timeout=2.0)
        s.close()
        return True
    except OSError:
        return False


if __name__ == "__main__":
    main()

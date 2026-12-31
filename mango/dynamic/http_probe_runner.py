#!/usr/bin/env python3
"""Bounded HTTP probe executor for an accepted runtime adapter.

Run this on the Linux VM as root (the accepted adapter uses qemu/chroot and
mounts). It starts the accepted adapter for each case, sends one raw HTTP
request, captures health/process-log evidence, and cleans up. It does not
interpret findings; the host-side orchestrator classifies the evidence.
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import signal
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path


def _rootfs_pids(rootfs: str) -> list[int]:
    """Find processes whose chroot root is this rootfs (qemu daemons included)."""
    root = Path(rootfs).resolve()
    if root == Path("/"):
        return []
    pids = []
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            if (entry / "root").resolve() == root:
                pids.append(int(entry.name))
        except (OSError, ValueError):
            continue
    return sorted(pids)


def _sysv_shm_ids() -> set[str]:
    try:
        text = subprocess.run(["ipcs", "-m"], capture_output=True, text=True,
                              timeout=5).stdout
    except Exception:
        return set()
    ids = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("0x") and parts[1].isdigit():
            ids.add(parts[1])
    return ids


def cleanup(rootfs: str, port: int, interfaces=(), shm_before=None) -> None:
    for pid in _rootfs_pids(rootfs):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(0.2)
    for pid in _rootfs_pids(rootfs):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    subprocess.run(["fuser", "-k", f"{port}/tcp"], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    for mount in ("proc", "sys"):
        subprocess.run(["umount", "-l", f"{rootfs}/{mount}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(rootfs + ".snapshot", ignore_errors=True)
    for name in ("tmp/syscfg.db", "tmp/syscfg.shmid"):
        try:
            os.unlink(str(Path(rootfs) / name))
        except OSError:
            pass
    for name in interfaces or ():
        if name:
            subprocess.run(["ip", "link", "del", str(name)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shm_before is not None:
        for shmid in sorted(_sysv_shm_ids() - set(shm_before)):
            subprocess.run(["ipcrm", "-m", shmid],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)


def start_server(rootfs: str, adapter: str, repo: str, timeout: float,
                 allow_host_sources: list[str], result_path: str, interfaces=(),
                 port: int = 80):
    cleanup(rootfs, port, interfaces)
    try:
        os.unlink(result_path)
    except OSError:
        pass
    before = set(Path("/tmp").glob("adapter-proc-*.log"))
    env = dict(os.environ)
    env["PYTHONPATH"] = repo
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [sys.executable, "-B", "-m", "mango.dynamic.adapter_executor",
           "--rootfs", rootfs, "--adapter", adapter,
           "--snapshot", "--timeout", str(timeout), "--result", result_path]
    for source in allow_host_sources:
        cmd.extend(["--allow-host-source", source])
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=max(60, timeout + 60), env=env)
    new_logs = sorted(set(Path("/tmp").glob("adapter-proc-*.log")) - before)
    try:
        result = json.loads(Path(result_path).read_text(encoding="utf-8"))
    except Exception:
        result = {"status": "missing_result", "stderr": proc.stderr[-2000:],
                  "stdout": proc.stdout[-2000:]}
    return result, new_logs, proc


def raw_request(host: str, port: int, path: str, body: str,
                method: str = "POST", auth: str = "", timeout: float = 8.0,
                cookies=None) -> dict:
    data = (body or "").encode("utf-8")
    headers = [
        f"Host: {host}",
        "Connection: close",
    ]
    if auth:
        token = base64.b64encode(auth.encode("utf-8")).decode("ascii")
        headers.append(f"Authorization: Basic {token}")
    if cookies:
        headers.append("Cookie: " + "; ".join(
            f"{name}={value}" for name, value in cookies.items()))
    if method.upper() == "POST":
        headers.extend([
            "Content-Type: application/x-www-form-urlencoded",
            f"Content-Length: {len(data)}",
        ])
    req = (f"{method.upper()} {path} HTTP/1.0\r\n" + "\r\n".join(headers)
           + "\r\n\r\n").encode("ascii") + (data if method.upper() == "POST" else b"")
    started = time.time()
    out = b""
    err = ""
    try:
        sock = socket.create_connection((host, int(port)), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(req)
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            out += chunk
            header_end = out.find(b"\r\n\r\n")
            if header_end >= 0:
                head = out[:header_end].decode("latin-1", "replace")
                match = re.search(r"(?im)^Content-Length:\s*(\d+)\s*$", head)
                if match and len(out) - (header_end + 4) >= int(match.group(1)):
                    break
        sock.close()
    except Exception as exc:  # noqa: BLE001
        err = f"{type(exc).__name__}: {exc}"
    return {
        "elapsed": round(time.time() - started, 2),
        "bytes": len(out),
        "first": out[:400].decode("latin-1", "replace"),
        "error": err,
    }


def jnap_request(host: str, port: int, action: str, body: str,
                 auth: str = "", timeout: float = 8.0) -> dict:
    """Send one JNAP action request and keep the JSON response for evidence."""
    data = (body or "").encode("utf-8")
    headers = {
        "Host": f"{host}:{port}",
        "Connection": "close",
        "Content-Type": "application/json",
        "Content-Length": str(len(data)),
    }
    if action:
        headers["X-JNAP-ACTION"] = action
    if auth:
        token = base64.b64encode(auth.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
        headers["X-JNAP-Authorization"] = f"Basic {token}"
    started = time.time()
    status = None
    out = b""
    err = ""
    conn = None
    try:
        conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
        conn.request("POST", "/JNAP/", body=data, headers=headers)
        reply = conn.getresponse()
        status = reply.status
        out = reply.read(8000)
    except Exception as exc:  # noqa: BLE001
        err = f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            conn.close()
    text = out.decode("utf-8", "replace")
    return {
        "elapsed": round(time.time() - started, 2),
        "status": status,
        "bytes": len(out),
        "body": text[:4000],
        "first": ((f"HTTP {status}\n" if status else "") + text[:400]),
        "error": err,
    }


def header_request(host: str, port: int, method: str, path: str, body: str,
                   headers=None, auth: str = "", timeout: float = 8.0) -> dict:
    """Send one request with caller-provided headers and capture headers/body."""
    data = (body or "").encode("utf-8")
    hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    hdrs.setdefault("Host", f"{host}:{port}")
    hdrs.setdefault("Connection", "close")
    if method.upper() == "POST" and not any(k.lower() == "content-length" for k in hdrs):
        hdrs["Content-Length"] = str(len(data))
    if auth and not any(k.lower() == "authorization" for k in hdrs):
        token = base64.b64encode(auth.encode("utf-8")).decode("ascii")
        hdrs["Authorization"] = f"Basic {token}"
    started = time.time()
    status = None
    out = b""
    set_cookie = []
    err = ""
    conn = None
    try:
        conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
        conn.request(method.upper(), path, body=data if method.upper() == "POST" else None,
                     headers=hdrs)
        reply = conn.getresponse()
        status = reply.status
        out = reply.read(8000)
        set_cookie = reply.headers.get_all("Set-Cookie") or []
    except Exception as exc:  # noqa: BLE001
        err = f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            conn.close()
    text = out.decode("utf-8", "replace")
    return {
        "elapsed": round(time.time() - started, 2),
        "status": status,
        "bytes": len(out),
        "body": text[:8000],
        "set_cookie": set_cookie,
        "first": ((f"HTTP {status}\n" if status else "") + text[:400]),
        "error": err,
    }


def run_pre_requests(host: str, port: int, pre_requests, timeout: float = 8.0):
    """Execute probe pre-requests and return a small cookie jar plus evidence."""
    cookies = {}
    evidence = []
    for request in pre_requests or []:
        headers = dict(request.get("headers") or {})
        if cookies:
            existing = headers.get("Cookie", "")
            value = "; ".join(f"{name}={value}" for name, value in cookies.items())
            headers["Cookie"] = f"{existing}; {value}" if existing else value
        result = header_request(
            host, port, str(request.get("method") or "POST"),
            str(request.get("path") or "/"), str(request.get("body") or ""),
            headers, timeout=timeout)
        for raw in result.get("set_cookie") or []:
            first = raw.split(";", 1)[0]
            if "=" in first:
                name, value = first.split("=", 1)
                cookies[name.strip()] = value.strip()
        regex = request.get("cookie_from_body")
        name = request.get("cookie_name")
        if regex and name:
            match = re.search(regex, result.get("body") or "")
            if match:
                cookies[name] = match.group(1)
        evidence.append({
            "method": request.get("method"), "path": request.get("path"),
            "status": result.get("status"), "bytes": result.get("bytes"),
            "error": result.get("error"),
        })
    return cookies, evidence


def resolve_marker(rootfs: str, marker: str) -> str:
    if marker.startswith(rootfs.rstrip("/") + "/") or marker == rootfs.rstrip("/"):
        return marker
    return str(Path(rootfs) / marker.lstrip("/"))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--repo", default="/home/vboxuser/mango-agent")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--adapter-timeout", type=float, default=30.0)
    parser.add_argument("--auth", default="", help="user:pass for HTTP Basic auth")
    parser.add_argument("--allow-host-source", action="append", default=[])
    parser.add_argument("--cases", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    cases = json.loads(Path(args.cases).read_text(encoding="utf-8-sig"))
    if not isinstance(cases, list):
        raise ValueError("cases must be a JSON list")
    try:
        adapter_data = json.loads(Path(args.adapter).read_text(encoding="utf-8-sig"))
        interfaces = sorted({
            str((step.get("args") or {}).get("name"))
            for action in (adapter_data.get("actions") or [])
            for step in (action.get("steps") or [])
            if step.get("kind") == "ensure_dummy_interface"
            and (step.get("args") or {}).get("name")
        })
    except Exception:
        interfaces = []
    rootfs = str(Path(args.rootfs))
    results = []
    for index, case in enumerate(cases):
        name = str(case.get("name") or f"case-{index + 1}")
        item = {"name": name, "path": case.get("path"), "method": case.get("method", "POST"),
                "body": case.get("body", ""), "markers": case.get("markers") or []}
        result_path = f"/tmp/mango-http-probe-adapter-{uuid.uuid4().hex}.json"
        shm_before = _sysv_shm_ids()
        server, logs, proc = start_server(
            rootfs, args.adapter, args.repo, args.adapter_timeout,
            args.allow_host_source, result_path, interfaces, port=args.port)
        item["server_status"] = server.get("status")
        if server.get("status") != "accepted":
            item["error"] = "server not accepted"
            item["server_result"] = str(server)[:2000]
            results.append(item)
            cleanup(rootfs, args.port, interfaces, shm_before=shm_before)
            continue
        try:
            item["health_before"] = raw_request(args.host, args.port, "/", "", "GET",
                                                args.auth, args.timeout)
            adapter_cookies = server.get("cookies") or {}
            if adapter_cookies:
                item["adapter_cookies"] = sorted(adapter_cookies)
            pre_requests = case.get("pre_requests") or []
            cookies = {}
            if pre_requests:
                cookies, pre_evidence = run_pre_requests(
                    args.host, args.port, pre_requests, args.timeout)
                item["pre_requests"] = pre_evidence
                item["cookies_obtained"] = sorted(cookies)
            kind = case.get("kind", "http")
            if kind == "blocking_dos":
                raw_text = case.get("raw_request") or ""
                raw_bytes = raw_text.encode("latin-1", "replace")
                hold = float(case.get("hold_seconds") or 1.5)
                health_path = case.get("health_path") or "/"
                item.update({"kind": "blocking_dos", "health_path": health_path,
                             "raw_request_bytes": len(raw_bytes),
                             "hold_seconds": hold})
                sock = None
                try:
                    sock = socket.create_connection((args.host, int(args.port)),
                                                    timeout=args.timeout)
                    sock.settimeout(args.timeout)
                    sock.sendall(raw_bytes)
                    time.sleep(hold)
                    item["health_during"] = raw_request(
                        args.host, args.port, health_path, "", "GET", args.auth,
                        float(case.get("health_timeout") or 3.0))
                    sock.close()
                    sock = None
                    time.sleep(0.8)
                    item["health_after"] = raw_request(
                        args.host, args.port, health_path, "", "GET", args.auth,
                        args.timeout)
                except Exception as exc:  # noqa: BLE001
                    item["raw_error"] = f"{type(exc).__name__}: {exc}"
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
            elif kind == "jnap":
                action = case.get("action") or ""
                item.update({"kind": "jnap", "action": action})
                item["response"] = jnap_request(
                    args.host, args.port, action, item["body"], args.auth, args.timeout)
                time.sleep(0.8)
                item["health_after"] = raw_request(
                    args.host, args.port, "/", "", "GET", args.auth, args.timeout)
            elif kind == "multipart":
                content_type = case.get("content_type") or ""
                headers = {"Content-Type": content_type}
                all_cookies = dict(adapter_cookies)
                all_cookies.update(cookies)
                if all_cookies:
                    headers["Cookie"] = "; ".join(
                        f"{name}={value}" for name, value in all_cookies.items())
                item.update({"kind": "multipart", "content_type": content_type})
                item["response"] = header_request(
                    args.host, args.port, item["method"], item["path"], item["body"],
                    headers, auth=args.auth, timeout=args.timeout)
                time.sleep(0.8)
                item["health_after"] = raw_request(
                    args.host, args.port, "/", "", "GET", args.auth, args.timeout)
            elif kind == "raw_http":
                raw_text = case.get("raw_request") or ""
                raw_bytes = raw_text.encode("latin-1", "replace")
                item.update({"kind": "raw_http", "raw_request_bytes": len(raw_bytes)})
                out = b""
                err = ""
                sock = None
                try:
                    sock = socket.create_connection((args.host, int(args.port)),
                                                    timeout=args.timeout)
                    sock.settimeout(args.timeout)
                    sock.sendall(raw_bytes)
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        out += chunk
                except Exception as exc:  # noqa: BLE001
                    err = f"{type(exc).__name__}: {exc}"
                finally:
                    if sock is not None:
                        sock.close()
                item["response"] = {
                    "elapsed": 0.0, "bytes": len(out),
                    "first": out[:400].decode("latin-1", "replace"),
                    "error": err,
                }
                time.sleep(0.8)
                item["health_after"] = raw_request(args.host, args.port, "/", "", "GET",
                                                   args.auth, args.timeout)
            else:
                item["response"] = raw_request(args.host, args.port, item["path"],
                                               item["body"], item["method"], args.auth,
                                               args.timeout, cookies=adapter_cookies)
                time.sleep(1.0)
                item["health_after"] = raw_request(args.host, args.port, "/", "", "GET",
                                                   args.auth, args.timeout)
            marker_paths = {m: resolve_marker(rootfs, m) for m in item["markers"]}
            item["markers_present"] = {m: os.path.exists(p) for m, p in marker_paths.items()}
            log_texts = []
            for log in logs:
                try:
                    log_texts.append(log.read_text(errors="replace")[-3000:])
                except OSError:
                    pass
            item["process_logs"] = "\n---\n".join(log_texts)[-4000:]
        finally:
            cleanup(rootfs, args.port, interfaces, shm_before=shm_before)
        results.append(item)
        try:
            os.unlink(result_path)
        except OSError:
            pass
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"rootfs": rootfs, "host": args.host,
                               "port": args.port, "results": results},
                              ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        out.chmod(0o644)
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

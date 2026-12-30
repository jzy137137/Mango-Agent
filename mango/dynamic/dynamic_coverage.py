"""Small QEMU execution/edge-coverage helper for dynamic requests.

This is the first Mango slice of FirmAgent's coverage feedback: run one request
under qemu-user with ``-d exec,nochain``, keep only guest PCs from the target
program's address window, and return the unique basic-block entry set.  It is
a coverage signal, not taint proof; normal dynamic verdicts stay unchanged.
"""
from __future__ import annotations

import http.client
import os
import re
import subprocess
import time
import uuid
from pathlib import Path

PC_RE = re.compile(r"\[[0-9a-f]+/([0-9a-f]+)/")
TRACE_RE = re.compile(r"Trace\s+(\d+):.*?\[[0-9a-f]+/([0-9a-f]+)/")


def parse_pcs(text: str) -> set[int]:
    """Extract guest PC values from QEMU ``-d exec`` Trace lines."""
    return {int(value, 16) for value in PC_RE.findall(text or "")}


def parse_edges(text: str) -> set[tuple[int, int]]:
    """Extract consecutive guest-PC transitions from a QEMU exec trace.

    Transitions are kept per ``Trace <n>`` stream so multi-threaded traces do
    not create cross-thread edges.  Repeated PCs are skipped; a self-loop is
    not treated as new branch coverage.  This is still a basic-block-transition
    signal, not a full edge table or taint proof.
    """
    edges: set[tuple[int, int]] = set()
    previous: dict[int | None, int] = {}
    for line in (text or "").splitlines():
        match = TRACE_RE.search(line)
        if match:
            stream = int(match.group(1))
            pc = int(match.group(2), 16)
        else:
            fallback = PC_RE.search(line)
            if not fallback:
                continue
            stream = None
            pc = int(fallback.group(1), 16)
        old = previous.get(stream)
        if old is not None and old != pc:
            edges.add((old, pc))
        previous[stream] = pc
    return edges


def coverage_command(runtime: dict, startup_args, trace_path: str,
                     dfilter: str | None = None) -> list[str]:
    """Build the chroot qemu command with exec tracing and optional range."""
    cmd = ["chroot", runtime["root"], runtime["guest_qemu"],
           "-d", "exec,nochain"]
    if dfilter:
        cmd += ["-dfilter", dfilter]
    cmd += ["-D", trace_path, runtime["guest_bin"], *list(startup_args or [])]
    return cmd


def _send_pre_requests(sequence, request, *, host, port, timeout, cookie=""):
    """Replay a validated pre-request sequence on a fresh traced service.

    Coverage runs each candidate against its own traced service, so cookies
    obtained by the initial dynamic pass do not exist here.  Replaying the
    accepted auth sequence (for example a Tenda /login/Auth POST) restores the
    authenticated state before the target payload is sent.
    """
    from mango.dynamic import dynamic_pre_requests
    jar = {}
    for part in str(cookie or "").split(";"):
        if "=" in part:
            name, value = part.strip().split("=", 1)
            jar[name] = value
    try:
        steps = dynamic_pre_requests.build_requests(
            sequence, request, host=host, port=int(port))
    except Exception as exc:                              # noqa: BLE001
        return False, f"pre-request build failed: {type(exc).__name__}: {exc}", ""
    for step in steps:
        headers = dict(step.get("headers") or {})
        headers = {key: value for key, value in headers.items()
                   if key.lower() not in ("content-length", "cookie")}
        if jar:
            headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in jar.items())
        connection = http.client.HTTPConnection(
            host, int(port), timeout=timeout)
        try:
            body = step.get("body")
            connection.request(
                str(step.get("method") or "POST"),
                str(step.get("path") or "/"),
                body=body if body else None, headers=headers)
            response = connection.getresponse()
            for header in response.msg.get_all("Set-Cookie") or []:
                pair = header.split(";", 1)[0].strip()
                if "=" in pair:
                    name, value = pair.split("=", 1)
                    jar[name] = value
            response.read(1024)
        except Exception as exc:                          # noqa: BLE001
            return False, (f"pre-request {step.get('method')} "
                           f"{step.get('path')} failed: "
                           f"{type(exc).__name__}: {exc}"), ""
        finally:
            connection.close()
    return True, "", "; ".join(f"{name}={value}" for name, value in jar.items())


def collect_for_request(request: dict, *, arch: str, rootfs: str, binary: str,
                        host: str, port: int, bootstrap_path: str | None = None,
                        timeout: float = 4.0, ready_timeout: float = 15.0,
                        dfilter: str | None = None, startup_args=None,
                        pre_requests=None,
                        log=print) -> dict:
    """Collect unique executed PCs for one request; does not alter verdicts.

    ``dfilter`` follows QEMU's ``start..end`` syntax (for example the executable
    segment of the target).  Without it the trace can be very large.
    """
    from mango.dynamic import dynamic_bof_offset as offset_probe
    from mango.dynamic import dynamic_runner
    runtime, reason = offset_probe.prepare_runtime(arch, rootfs, binary)
    if not runtime:
        raise ValueError(reason or "无法准备 qemu runtime")
    if startup_args is None:
        startup_args = (dynamic_runner.find_runtime(arch, rootfs, binary) or {}).get("args") or []
    token = uuid.uuid4().hex[:12]
    guest_trace = f"/tmp/mango_cov_{token}.log"
    host_trace = Path(rootfs) / guest_trace.lstrip("/")
    host_err = Path(rootfs) / "tmp" / f"mango_cov_{token}.err"
    host_trace.parent.mkdir(parents=True, exist_ok=True)
    try:
        host_trace.unlink()
    except FileNotFoundError:
        pass
    cmd = coverage_command(runtime, startup_args, guest_trace, dfilter=dfilter)
    result = {"ok": False, "ready": False, "cookie": False, "sent": False,
              "pcs": set(), "edges": set(), "lines": 0, "bytes": 0,
              "error": "", "exit": None}
    proc = None
    try:
        env = dict(os.environ)
        env.update(runtime.get("env") or {})
        with host_err.open("wb") as err:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=err,
                                    stderr=subprocess.STDOUT, cwd=runtime["root"],
                                    env=env, start_new_session=True)
            ready, cookie, ready_error = offset_probe._wait_service(
                host, port, bootstrap_path, ready_timeout, proc)
            result["ready"] = bool(ready)
            result["cookie"] = bool(cookie)
            if not ready:
                result["error"] = ready_error or "服务未就绪"
                return result
            if pre_requests:
                ok, error, cookie = _send_pre_requests(
                    pre_requests, request, host=host, port=port,
                    timeout=timeout, cookie=cookie)
                if not ok:
                    result["error"] = error
                    return result
            seed_cookie = ""
            for key, value in (request.get("headers") or {}).items():
                if str(key).lower() == "cookie":
                    seed_cookie = str(value)
                    break
            if seed_cookie:
                cookie = "; ".join(part for part in (cookie, seed_cookie) if part)
            sent, send_error = offset_probe._send_payload(
                request, host, port, cookie, timeout)
            result["sent"] = bool(sent)
            result["ok"] = bool(sent)
            result["error"] = send_error or ""
            time.sleep(0.7)
            result["exit"] = proc.poll()
    except Exception as exc:                                  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            offset_probe._kill(proc)
        except Exception:                                    # noqa: BLE001
            pass
        try:
            # webs/httpd can daemonize and be reparented to init after the
            # coverage wrapper exits; _kill(proc) alone then leaves port 80
            # occupied for the next case.  Kill the guest process by name too.
            dynamic_runner._kill_guest(runtime.get("guest_bin", ""))
        except Exception:                                    # noqa: BLE001
            pass
        try:
            raw = host_trace.read_bytes()
        except OSError:
            raw = b""
        result["bytes"] = len(raw)
        text = raw.decode("latin-1", "replace")
        result["lines"] = text.count("\n")
        result["pcs"] = parse_pcs(text)
        result["edges"] = parse_edges(text)
        try:
            result["stderr_tail"] = host_err.read_bytes()[-1200:].decode(
                "utf-8", "replace")
        except OSError:
            result["stderr_tail"] = ""
        for path in (host_trace, host_err):
            try:
                path.unlink()
            except OSError:
                pass
    return result


__all__ = ["coverage_command", "parse_pcs", "parse_edges",
           "collect_for_request"]

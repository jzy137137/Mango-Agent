"""Dynamic verification for GL-style JSON-RPC candidate plans.

The ELF-oriented ``new_firmware_runner`` assumes form/query requests derived
from an IDA study.  GL.iNet's ``/rpc`` management plane is different: an
accepted adapter must first bring up nginx, ubus/rpcd, fcgiwrap and
``gl-ngx-session``; a client then performs the challenge/login handshake and
invokes ``call`` with ``[sid, object, method, args]``.

This module is the generic RPC layer for that transport.  It:

* runs a fresh adapter through :class:`AdapterExecutor` and verifies its
  acceptance checks;
* authenticates using the challenge algorithm advertised by the target
  (``alg`` / ``salt`` / ``nonce``), with the lab password supplied only via an
  environment variable;
* executes an explicit candidate plan (baseline and probe argument sets);
* records HTTP responses, error codes, observed file effects and verdicts.

It does not invent payloads for arbitrary methods.  Static/model triage is
expected to produce the plan; this module makes execution, marker detection
and evidence collection deterministic.

Plan schema (``mango-rpc-plan/1``)::

    {
      "schema": "mango-rpc-plan/1",
      "auth": {"protocol": "gl-rpc", "endpoint": "/rpc", "username": "root",
               "password_env": "MANGO_RPC_PASSWORD",
               "shadow_salt": "slatetes", "shadow_alg": 1,
               "shadow_hash_env": "SLATE_TEST_HASH"},
      "candidates": [{
        "id": "R082", "object": "ui", "method": "update_langs",
        "baseline": {"name": "legit", "args": {...}},
        "probes": [{"name": "newline-tab-injection", "args": {...},
                    "marker_path": "/tmp/marker", "wait_marker_s": 90,
                    "observe_paths": ["/etc/config/gl_timer"]}]
      }]
    }
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import signal
import shutil
import subprocess
import time
from pathlib import Path

from mango.dynamic.adapter_executor import AdapterExecutor

SCHEMA = "mango-rpc-plan/1"
RESULT_SCHEMA = "mango-rpc-dynamic/1"
_MAX_BODY = 200_000


class RpcError(RuntimeError):
    pass


def _post_json(host: str, port: int, endpoint: str, payload: dict,
               *, timeout: float = 20.0) -> dict:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
    try:
        conn.request("POST", endpoint, body=body, headers={
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "close",
        })
        response = conn.getresponse()
        raw = response.read()
        parsed = None
        try:
            parsed = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            parsed = None
        return {
            "http_status": response.status,
            "json": parsed,
            "body_text": raw.decode("utf-8", "replace")[:_MAX_BODY],
        }
    finally:
        conn.close()


def _password_hash(alg: int, salt: str, password: str) -> str:
    """Compute the shadow-style hash advertised by an OpenWrt/gl-session peer."""
    algorithm = int(alg)
    if algorithm == 1:
        prefix = "$1$"
    elif algorithm == 5:
        prefix = "$5$"
    elif algorithm == 6:
        prefix = "$6$"
    else:
        raise RpcError(f"unsupported crypt algorithm: {algorithm}")
    try:
        import crypt  # type: ignore[import-not-found]
    except Exception:
        crypt = None
    if crypt is not None:
        value = crypt.crypt(password, prefix + salt)
        if value and value.startswith(prefix):
            return value
    openssl = shutil.which("openssl")
    if not openssl:
        raise RpcError("cannot compute crypt hash: no crypt module or openssl")
    result = subprocess.run(
        [openssl, "passwd", f"-{algorithm}", "-salt", salt, password],
        capture_output=True, text=True, timeout=20)
    if result.returncode != 0 or not result.stdout.strip().startswith(prefix):
        raise RpcError(f"openssl passwd failed: {result.stderr[-200:]}")
    return result.stdout.strip()


def login(host: str, port: int, endpoint: str, username: str, password: str,
          *, timeout: float = 20.0, post=None) -> dict:
    """Perform challenge/login and return session metadata (never the password)."""
    post = post or (lambda payload: _post_json(
        host, port, endpoint, payload, timeout=timeout))
    challenge_reply = post({
        "method": "challenge", "params": {"username": username}})
    challenge_doc = challenge_reply.get("json") or {}
    if challenge_reply.get("http_status") != 200 or not isinstance(challenge_doc, dict):
        raise RpcError(f"challenge failed: HTTP {challenge_reply.get('http_status')}")
    challenge = challenge_doc.get("result")
    if not isinstance(challenge, dict):
        raise RpcError(f"challenge returned error: {challenge_doc.get('error')}")
    alg = challenge.get("alg")
    salt = challenge.get("salt")
    nonce = challenge.get("nonce")
    if alg is None or not salt or not nonce:
        raise RpcError("challenge missing alg/salt/nonce")
    pw_hash = _password_hash(int(alg), str(salt), password)
    digest = hashlib.sha256(
        f"{username}:{pw_hash}:{nonce}".encode("utf-8")).hexdigest()
    login_reply = post({
        "method": "login",
        "params": {"username": username, "hash": digest},
    })
    login_doc = login_reply.get("json") or {}
    result = login_doc.get("result") if isinstance(login_doc, dict) else None
    if login_reply.get("http_status") != 200 or not isinstance(result, dict) or not result.get("sid"):
        raise RpcError(f"login failed: {login_doc.get('error') or login_reply.get('body_text', '')[:200]}")
    return {
        "algorithm": int(alg),
        "nonce_present": True,
        "http_status": login_reply.get("http_status"),
        "sid_present": bool(result.get("sid")),
        "sid_length": len(str(result.get("sid"))),
        "username": result.get("username") or username,
        "sid": str(result.get("sid")),
        "login_http_status": login_reply.get("http_status"),
    }


def _read_text_limited(path: Path, limit: int = 20_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _observe(rootfs: Path, paths, marker: Path | None) -> dict:
    observed = []
    for raw in paths or []:
        relative = str(raw).lstrip("/")
        path = rootfs / relative
        observed.append({
            "path": str(raw),
            "exists": path.exists(),
            "text": _read_text_limited(path) if path.is_file() else "",
        })
    marker_state = None
    if marker is not None:
        marker_state = {
            "path": "/" + str(marker.relative_to(rootfs)).replace("\\", "/"),
            "exists": marker.exists(),
            "size": marker.stat().st_size if marker.is_file() else None,
        }
    return {"paths": observed, "marker": marker_state}


def _wait_marker(marker: Path, timeout_s: float, poll_s: float = 1.0) -> dict:
    started = time.monotonic()
    while time.monotonic() - started <= max(0.0, timeout_s):
        if marker.exists():
            return {"observed": True,
                    "waited_s": round(time.monotonic() - started, 2),
                    "size": marker.stat().st_size}
        time.sleep(min(poll_s, max(0.1, timeout_s - (time.monotonic() - started))))
    return {"observed": False,
            "waited_s": round(time.monotonic() - started, 2)}


def _listener_identity(port: int, rootfs: Path) -> dict:
    """Return listener PIDs and whether any belongs to *rootfs*."""
    from mango.dynamic import runtime_env
    pids = runtime_env.listener_pids(port)
    roots = {}
    for pid in pids:
        try:
            roots[str(pid)] = os.path.realpath(f"/proc/{pid}/root")
        except OSError:
            roots[str(pid)] = ""
    target = os.path.realpath(str(rootfs))
    return {
        "port": port,
        "pids": pids,
        "roots": roots,
        "target_root": target,
        "verified": any(value == target for value in roots.values()),
    }


def _clear_port_listeners(port: int, *, timeout: float = 5.0) -> list[int]:
    from mango.dynamic import runtime_env
    killed = []
    for sig in (signal.SIGTERM, signal.SIGKILL):
        pids = runtime_env.listener_pids(port)
        if not pids:
            break
        for pid in pids:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
            else:
                if pid not in killed:
                    killed.append(pid)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and runtime_env.listener_pids(port):
            time.sleep(0.1)
        if not runtime_env.listener_pids(port):
            break
    return killed


def run_candidate(rootfs: Path, host: str, port: int, endpoint: str,
                  sid: str, candidate: dict, *, timeout: float = 20.0,
                  post=None) -> dict:
    post = post or (lambda payload: _post_json(
        host, port, endpoint, payload, timeout=timeout))
    obj = str(candidate.get("object") or "")
    method = str(candidate.get("method") or "")
    if not obj or not method:
        raise RpcError("candidate requires object and method")

    def call(args):
        return post({"method": "call", "params": [sid, obj, method, args]})

    def evaluate(spec, *, wait_marker_s=0.0, baseline=False):
        name = str(spec.get("name") or ("baseline" if baseline else "probe"))
        args = spec.get("args")
        if args is None:
            args = {}
        marker_path = spec.get("marker_path")
        marker = None
        if marker_path:
            marker = rootfs / str(marker_path).lstrip("/")
            try:
                if marker.exists() or marker.is_symlink():
                    marker.unlink()
            except OSError:
                pass
        reply = call(args)
        document = reply.get("json")
        rpc_error = document.get("error") if isinstance(document, dict) else None
        marker_result = {"observed": False, "waited_s": 0.0}
        if marker is not None:
            wait_s = float(spec.get("wait_marker_s", 0.0) or 0.0)
            if wait_s > 0:
                marker_result = _wait_marker(marker, wait_s)
            else:
                marker_result = {"observed": marker.exists(),
                                 "waited_s": 0.0}
        observed = _observe(rootfs, spec.get("observe_paths") or [], marker)
        http_ok = reply.get("http_status") == 200 and rpc_error is None
        if baseline:
            verdict = "baseline_ok" if http_ok else "baseline_failed"
        elif marker is not None:
            verdict = ("dynamic_confirmed"
                       if http_ok and marker_result.get("observed")
                       else "dynamic_no_effect" if http_ok
                       else "dynamic_unverified")
        else:
            verdict = "dynamic_request_completed" if http_ok else "dynamic_unverified"
        return {
            "name": name,
            "args": args,
            "http_status": reply.get("http_status"),
            "rpc_error": rpc_error,
            "result_present": bool(isinstance(document, dict)
                                   and "result" in document),
            "response_excerpt": reply.get("body_text", "")[:4000],
            "marker": marker_result,
            "observed": observed,
            "verdict": verdict,
            "positive": verdict == "dynamic_confirmed",
        }

    baseline_spec = candidate.get("baseline") or {}
    baseline = evaluate(baseline_spec, baseline=True) if baseline_spec else None
    probes = [evaluate(spec, wait_marker_s=float(spec.get("wait_marker_s", 0.0) or 0.0))
              for spec in (candidate.get("probes") or [])]
    positives = [probe for probe in probes if probe.get("positive")]
    if positives:
        verdict = "dynamic_confirmed"
    elif probes and all(p.get("http_status") == 200 for p in probes):
        verdict = "dynamic_no_effect"
    else:
        verdict = "dynamic_unverified"
    return {
        "id": candidate.get("id"),
        "object": obj,
        "method": method,
        "sources": candidate.get("sources") or [],
        "baseline": baseline,
        "probes": probes,
        "verdict": verdict,
        "positive": bool(positives),
        "positive_probes": [p.get("name") for p in positives],
    }


def _adapter_http(adapter: dict, default_host: str, default_port: int):
    for action in adapter.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") == "http_request":
                args = step.get("args") or {}
                return (str(args.get("host") or default_host),
                        int(args.get("port") or default_port))
    return default_host, default_port


def run_plan(rootfs, adapter_path, plan_path, *, host=None, port=None,
             timeout: float = 30.0, clear_port: bool = True, log=print) -> dict:
    rootfs = Path(rootfs).resolve()
    adapter = json.loads(Path(adapter_path).read_text(encoding="utf-8-sig"))
    plan = json.loads(Path(plan_path).read_text(encoding="utf-8-sig"))
    if plan.get("schema") not in (None, SCHEMA):
        raise RpcError(f"unsupported plan schema: {plan.get('schema')!r}")
    auth = plan.get("auth") or {}
    password_env = str(auth.get("password_env") or "")
    password = os.environ.get(password_env, "") if password_env else ""
    if not password:
        raise RpcError(
            f"lab password environment variable {password_env or '<unset>'} is empty")
    shadow_hash_env = str(auth.get("shadow_hash_env") or "")
    saved_env = None
    if shadow_hash_env:
        salt = str(auth.get("shadow_salt") or "slatetes")
        alg = int(auth.get("shadow_alg") or 1)
        saved_env = os.environ.get(shadow_hash_env)
        os.environ[shadow_hash_env] = _password_hash(alg, salt, password)
    adapter_host, adapter_port = _adapter_http(adapter, "127.0.0.1", 80)
    host = host or adapter_host
    port = int(port or adapter_port)
    exe = AdapterExecutor(
        rootfs, timeout=timeout, http_host=host, http_port=port,
        allowed_host_source_prefixes=(
            "/usr/bin/qemu-", "/usr/libexec/qemu-binfmt/"))
    started = time.monotonic()
    result = {
        "schema": RESULT_SCHEMA,
        "plan": str(Path(plan_path).resolve()),
        "adapter": str(Path(adapter_path).resolve()),
        "rootfs": str(rootfs),
        "host": host,
        "port": port,
    }
    warnings = exe.preflight(adapter)
    if warnings:
        result.update({"stage": "preflight_failed", "status": "preflight_failed",
                       "warnings": warnings})
        return result
    from mango.dynamic import runtime_env
    runtime_env.ensure_runtime_dirs(rootfs, log=log)
    runtime_env.ensure_proc_mounts(rootfs, log=log)
    runtime_env.ensure_device_mounts(rootfs, log=log)
    if clear_port:
        cleared = _clear_port_listeners(port)
        if cleared:
            result["cleared_listeners"] = cleared
            log(f"[rpc-runner] cleared stale port {port} listeners: {cleared}")
    try:
        adapter_result = exe.finalize_acceptance(adapter, exe.run(adapter))
        result["adapter_status"] = adapter_result.get("status")
        result["adapter_acceptance"] = adapter_result.get("acceptance")
        if adapter_result.get("status") not in ("accepted", "executed"):
            result.update({"stage": "runtime_failed",
                           "status": adapter_result.get("status"),
                           "adapter_result": adapter_result})
            return result
        identity = _listener_identity(port, rootfs)
        result["service_identity"] = identity
        if not identity["verified"]:
            result.update({
                "stage": "service_identity_mismatch",
                "status": "service_identity_mismatch",
                "adapter_result": adapter_result,
            })
            return result
        endpoint = str(auth.get("endpoint") or "/rpc")
        login_meta = login(
            host, port, endpoint, str(auth.get("username") or "root"),
            password, timeout=timeout)
        sid = login_meta.pop("sid")
        result["auth"] = login_meta
        candidates = []
        for candidate in plan.get("candidates") or []:
            log(f"[rpc-runner] {candidate.get('id')} "
                f"{candidate.get('object')}.{candidate.get('method')}")
            candidates.append(run_candidate(
                rootfs, host, port, endpoint, sid, candidate,
                timeout=timeout))
        result["candidates"] = candidates
        result["positive_count"] = sum(
            1 for item in candidates if item.get("positive"))
        result["status"] = ("dynamic_done" if result["positive_count"]
                            else "dynamic_no_positive")
        result["stage"] = "dynamic_done"
        result["elapsed_s"] = round(time.monotonic() - started, 1)
        return result
    finally:
        exe.terminate_children()
        exe.cleanup_interfaces()
        runtime_env.release_device_mounts(rootfs, log=log)
        runtime_env.release_proc_mounts(rootfs, log=log)
        if shadow_hash_env:
            if saved_env is None:
                os.environ.pop(shadow_hash_env, None)
            else:
                os.environ[shadow_hash_env] = saved_env


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--no-clear-port", action="store_true",
                        help="do not terminate pre-existing listeners on --port")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    result = run_plan(
        args.rootfs, args.adapter, args.plan,
        host=args.host, port=args.port, timeout=args.timeout,
        clear_port=not args.no_clear_port)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print(json.dumps({
        "status": result.get("status"),
        "adapter_status": result.get("adapter_status"),
        "positive_count": result.get("positive_count", 0),
        "candidates": [
            {"id": item.get("id"),
             "method": f"{item.get('object')}.{item.get('method')}",
             "verdict": item.get("verdict")}
            for item in result.get("candidates") or []
        ],
    }, ensure_ascii=False))
    return 0 if result.get("status") == "dynamic_done" else 1


if __name__ == "__main__":
    raise SystemExit(main())

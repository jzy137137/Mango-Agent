"""New-firmware loop connector: accepted runtime adapter -> auto_loop.

This is deliberately *not* a truth/recall runner.  It takes a firmware with a
static report (no prebuilt service profile or trigger recipe), starts the
service with an accepted runtime adapter produced by the existing
StagedDiscoveryAgent/AdapterComposer/AutoRepairLoop/RuntimeProbeAgent stack,
then runs auto_loop with endpoint discovery.

    sudo python3 -m mango.dynamic.new_firmware_runner \
        --rootfs /path/rootfs --reports /path/reports \
        --binary /path/rootfs/sbin/httpd \
        --adapter /path/accepted_adapter.json --out result.json
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import posixpath
import socket
import subprocess
import time
from pathlib import Path

from mango.dynamic import auto_batch, auto_loop
from mango.dynamic.adapter_executor import AdapterExecutor


def _host_source_allowlist(adapter: dict) -> list[str]:
    """Allow copy_host_file directories explicitly named by the adapter."""
    sources = set()
    for action in (adapter or {}).get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") != "copy_host_file":
                continue
            src = str((step.get("args") or {}).get("src") or "")
            if src.startswith("/home/"):
                sources.add(posixpath.dirname(src).rstrip("/") + "/")
    return sorted(sources)


def _cleanup_rootfs_mounts(rootfs) -> None:
    """Auto_loop mounts proc/sys in the rootfs; unmount so snapshots stay small."""
    root = Path(rootfs)
    for rel in ("proc", "sys"):
        subprocess.run(["umount", "-l", str(root / rel)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        from mango.dynamic import runtime_env
        runtime_env.release_device_mounts(root, log=lambda *a: None)
    except Exception:                                      # noqa: BLE001
        pass


def _terminate_rootfs_processes(rootfs) -> list[int]:
    """Kill processes whose /proc/<pid>/root is this rootfs (qemu/cfmd/httpd)."""
    if os.name != "posix" or not Path("/proc").is_dir():
        return []
    target = os.path.realpath(str(rootfs))
    pids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            if os.path.realpath(str(entry / "root")) == target:
                pids.append(int(entry.name))
        except OSError:
            continue
    for pid in pids:
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    return pids


def _record_from_loop(folder, function, result, *, use_support_profile):
    env = result.get("environment") or {}
    return {
        "folder": folder.name, "function": function,
        "status": result.get("status"),
        "dynamic_verdicts": result.get("dynamic_verdicts"),
        "positive_chains": result.get("positive_chains"),
        "dynamic_ran": result.get("dynamic_ran"),
        "dynamic_profile": env.get("profile"),
        "dynamic_support_profile_enabled": env.get(
            "support_profile_enabled", bool(use_support_profile)),
        "coverage_ran": False,
        "coverage_positive_chains": [],
    }


def _with_run_conditions(result, *, rootfs, binary, arch, host, port, adapter,
                         use_support_profile, coverage_feedback, auto_endpoint,
                         timeout, max_payloads, auth_pre, records,
                         service_identity_gate=False,
                         service_identity_record=False, init_probe=None,
                         capture_log=None):
    from mango.dynamic import run_conditions

    result["run_conditions"] = run_conditions.build_conditions(
        rootfs=rootfs, binary=binary, arch=arch, host=host, port=port,
        adapter=adapter,
        dynamic_support_profile_enabled=use_support_profile,
        dynamic_profiles_used=sorted({
            str(record.get("dynamic_profile")) for record in records
            if record.get("dynamic_profile")}),
        coverage_feedback=coverage_feedback, auto_endpoint=auto_endpoint,
        auth_pre_requests=auth_pre, timeout=timeout,
        max_payloads=max_payloads,
        init_probe=init_probe,
        service_identity_gate=service_identity_gate,
        service_identity_record=service_identity_record,
        capture_log=capture_log)
    return result


def _latest_init_probe(repaired: dict) -> dict | None:
    for entry in reversed(repaired.get("trace") or []):
        if entry.get("init_runtime"):
            return entry["init_runtime"]
    return None


def service_binary_paths(rootfs, binary) -> list[str]:
    """Return a rootfs-absolute target path for the pipeline's binary."""
    root = str(rootfs).replace("\\", "/").rstrip("/")
    target = str(binary).replace("\\", "/")
    if root and target.startswith(root + "/"):
        rel = target[len(root) + 1:]
        if rel:
            return ["/" + rel]
    return []


def expected_service_binaries(rootfs, binary, adapter=None) -> list[str]:
    """Expected listener binaries from the pipeline target and adapter."""
    paths = set(service_binary_paths(rootfs, binary))
    for action in (adapter or {}).get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") != "start_process":
                continue
            argv = (step.get("args") or {}).get("argv") or []
            if argv and str(argv[0]).startswith("/"):
                paths.add(str(argv[0]))
    return sorted(paths)


def _identity_dynamic_kwargs(rootfs, binary, adapter, *, gate, record) -> dict:
    if not (gate or record):
        return {}
    return {
        "service_identity_expected": expected_service_binaries(
            rootfs, binary, adapter),
        "service_identity_gate": bool(gate),
        "service_identity_record": bool(record),
    }


def _service_identity_for(rootfs, host, port, binary, adapter,
                          snapshot=None) -> dict:
    from mango.dynamic import init_runtime

    expected = expected_service_binaries(rootfs, binary, adapter)
    try:
        return init_runtime.verify_listener_identity(
            rootfs, host=host, port=port,
            expected_binaries=expected, snapshot=snapshot)
    except Exception as exc:                           # noqa: BLE001
        return {"schema": "mango-service-identity/1",
                "host": str(host or ""), "port": int(port),
                "verified": None, "expected_binaries": expected,
                "matched": [],
                "error": f"{type(exc).__name__}: {exc}"}


def adapter_host_port(adapter, default_host="127.0.0.1", default_port=80):
    """Infer the runtime host/port from the accepted adapter's own steps.

    A Tenda-style adapter can create br0 (192.168.0.1) while the generic
    dynamic default is 127.0.0.1 -> no-listener/unverified.  Prefer the
    adapter's wait_port (the concrete service-ready target), then request
    hosts, then the dummy interface address.
    """
    actions = adapter.get("actions") or []
    for kind in ("wait_port", "http_request"):
        for action in actions:
            for step in action.get("steps") or []:
                if step.get("kind") != kind:
                    continue
                args = step.get("args") or {}
                host = args.get("host")
                if host:
                    try:
                        return str(host), int(args.get("port") or default_port)
                    except (TypeError, ValueError):
                        return str(host), default_port
    for action in actions:
        for step in action.get("steps") or []:
            if step.get("kind") == "ensure_dummy_interface":
                cidr = str((step.get("args") or {}).get("cidr") or "")
                if cidr:
                    return cidr.split("/", 1)[0], default_port
    return default_host, default_port


def _auth_header_value(auth):
    if isinstance(auth, str) and auth:
        return auth
    if isinstance(auth, dict):
        scheme = str(auth.get("type", "basic")).lower()
        if scheme == "basic":
            raw = f"{auth.get('username', '')}:{auth.get('password', '')}"
            return "Basic " + base64.b64encode(
                raw.encode("utf-8")).decode("ascii")
        if scheme == "bearer" and auth.get("token"):
            return "Bearer " + str(auth["token"])
    return None


def _accepted_auth_pre_requests(adapter):
    """Turn an accepted adapter's login HTTP sequence into dynamic pre-requests.

    Only adapters with a POST to a login/auth-looking path are considered an
    authentication flow.  A service that merely GETs a login page (or a
    firmware whose known crashes need no login) keeps the old behavior.
    The adapter's probe HTTP checks are replayed as a preamble (they may set
    the session cookie even when the probe has no login POST), followed by
    action HTTP steps through the login POST.  Some services answer the first
    login POST with a challenge and only accept a second POST; some append a
    GET / to complete authentication.  Consecutive GETs after the login POST
    in the same action are retained, while unrelated mutating steps are not.
    """
    def login_index(items):
        last = -1
        for index, (action_name, method, path, args) in enumerate(items):
            path_low = path.lower()
            headers_low = {str(k).lower(): str(v).lower()
                           for k, v in (args.get("headers") or {}).items()}
            body_low = str(args.get("body") or "").lower()
            protocol_login = (
                headers_low.get("api-action") in ("login", "logon", "signin")
                or "<login>" in body_low or "loginpassword" in body_low)
            login_like = (any(token in path_low
                              for token in ("login", "logon", "signin", "auth"))
                          or any(token in action_name
                                 for token in ("login", "logon", "signin"))
                          or (method == "POST" and protocol_login))
            if method == "POST" and login_like:
                last = index
        return last

    def probe_steps():
        out = []
        for step in adapter.get("probe") or []:
            if step.get("kind") != "http_request":
                continue
            args = step.get("args") or {}
            out.append(("probe", str(args.get("method") or "GET").upper(),
                        str(args.get("path") or ""), args))
        return out

    http_steps = []
    for action in adapter.get("actions") or []:
        action_name = str(action.get("name") or "").lower()
        for step in action.get("steps") or []:
            if step.get("kind") != "http_request":
                continue
            args = step.get("args") or {}
            http_steps.append((action_name,
                               str(args.get("method") or "GET").upper(),
                               str(args.get("path") or ""), args))
    probes = probe_steps()
    probe_login = login_index(probes)
    action_login = login_index(http_steps)
    if probe_login < 0 and action_login < 0:
        return None
    # The accepted probe sequence may establish the login page/session before
    # the login POST even when the probe itself has no login POST (for example
    # Tenda's GET / and GET /login.html probes).  These are already known
    # healthy requests, so replay them as the preamble instead of dropping
    # them just because probe_login is absent.
    chosen = list(probes)
    if action_login >= 0:
        chosen.extend(http_steps[:action_login + 1])
        login_action, _method, _path, _args = http_steps[action_login]
        # Some accepted adapters add a GET / after the login POST to finish
        # authentication.  Keep only consecutive GET probes from the same
        # action; do not replay unrelated mutating requests.
        for entry in http_steps[action_login + 1:]:
            if entry[0] != login_action:
                break
            if entry[1] != "GET":
                break
            chosen.append(entry)
    steps = []
    for action_name, method, path, args in chosen:
        headers = {str(k): str(v)
                   for k, v in (args.get("headers") or {}).items()}
        auth_header = _auth_header_value(args.get("auth"))
        if auth_header:
            headers.setdefault("Authorization", auth_header)
        body = args.get("body")
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        item = {"method": method, "path": path, "headers": headers,
                "note": "accepted-adapter auth: " + action_name}
        if args.get("dhmapi_without_login"):
            item["dhmapi_without_login"] = str(
                args["dhmapi_without_login"])
        if method == "POST" or body not in (None, ""):
            item["body"] = str(body or "")
        steps.append(item)
    try:
        from mango.dynamic import dynamic_pre_requests
        return dynamic_pre_requests.validate({
            "schema": dynamic_pre_requests.SCHEMA,
            "name": "accepted-adapter-auth",
            "description": "login/auth HTTP sequence from the accepted adapter",
            "scope": "chain",
            "steps": steps,
        })
    except Exception:                                       # noqa: BLE001
        return None


def _accepted_auth_credential(adapter):
    """Recover Basic credentials from the accepted adapter's evidence.

    Some services authenticate with an Authorization header that is already
    present on the accepted adapter's final HTTP request (for example a GET
    /login.cgi).  Dynamic requests still need that header.  This is derived
    from the accepted evidence, not firmware-specific knowledge.
    """
    credentials = None
    for action in adapter.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") != "http_request":
                continue
            args = step.get("args") or {}
            auth = args.get("auth")
            if isinstance(auth, dict) and str(
                    auth.get("type", "basic")).lower() == "basic":
                credentials = f"{auth.get('username', '')}:" \
                              f"{auth.get('password', '')}"
            elif isinstance(auth, str) and ":" in auth:
                credentials = auth
            for key, value in (args.get("headers") or {}).items():
                if str(key).lower() != "authorization":
                    continue
                text = str(value or "")
                if not text.lower().startswith("basic "):
                    continue
                try:
                    decoded = base64.b64decode(text.split(None, 1)[1]).decode(
                        "utf-8")
                except Exception:                           # noqa: BLE001
                    continue
                if ":" in decoded:
                    credentials = decoded
    return credentials


def _accepted_control_request(adapter):
    """Use the accepted adapter's last successful GET as a healthy control.

    GET / is not healthy on every firmware (some services crash on the root
    page before a login route is hit).  The accepted adapter has already
    proven one HTTP GET works.  Reusing its method/path/headers as the dynamic
    control is generic and auditable.  POST/login flows are intentionally not
    used here; they keep the original harmless GET / control.
    """
    selected = None
    for action in adapter.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") != "http_request":
                continue
            args = step.get("args") or {}
            if str(args.get("method") or "GET").upper() != "GET":
                continue
            path = str(args.get("path") or "")
            if not path:
                continue
            headers = {}
            for key, value in (args.get("headers") or {}).items():
                if str(key).lower() in ("host", "content-length"):
                    continue
                headers[str(key)] = str(value)
            auth_header = _auth_header_value(args.get("auth"))
            if auth_header:
                headers.setdefault("Authorization", auth_header)
            selected = {
                "function": "<control>", "sink": "", "sink_category": "",
                "param": "", "value": "", "path": path, "method": "GET",
                "headers": headers, "body": "",
                "desc": "accepted adapter 健康请求",
            }
    return selected


def _dynamic_marker(function: str) -> str:
    """Short path-free marker: some upload handlers reject '/' in filenames."""
    digest = hashlib.sha1(str(function or "f").encode("utf-8")).hexdigest()[:10]
    return "m" + digest


def _dynamic_marker_command(function: str, rootfs=None) -> str:
    """Prefer touch when present; otherwise use a shell-builtin redirection."""
    marker = _dynamic_marker(function)
    if rootfs:
        root = Path(rootfs)
        for relative in ("bin/touch", "usr/bin/touch", "sbin/touch",
                         "usr/sbin/touch"):
            path = root / relative
            if path.exists() or path.is_symlink():
                return "touch " + marker
    return "echo x>" + marker


_TWO_CHAR_NAME_CACHE: dict[str, set[str]] = {}


def _existing_two_char_names(rootfs) -> set[str]:
    if not rootfs:
        return set()
    key = str(Path(rootfs).resolve())
    if key in _TWO_CHAR_NAME_CACHE:
        return _TWO_CHAR_NAME_CACHE[key]
    names = set()
    try:
        for base, dirs, files in os.walk(key):
            dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev")]
            names.update(name for name in files if len(name) == 2)
    except OSError:
        pass
    _TWO_CHAR_NAME_CACHE[key] = names
    return names


def _short_dynamic_marker(function: str, rootfs=None) -> str:
    """Two-char marker for exact-length command payloads (e.g. strlen == 8)."""
    digest = hashlib.sha1(str(function or "f").encode("utf-8")).hexdigest()
    existing = _existing_two_char_names(rootfs)
    for prefix in ("q", "z", "x", "k", "v", "w"):
        for char in digest:
            candidate = prefix + char
            if candidate not in existing:
                return candidate
    return "q" + digest[0]


def _service_reachable(host, port, timeout=4.0):
    try:
        with socket.create_connection((str(host), int(port)),
                                      timeout=max(0.2, min(float(timeout), 4.0))):
            return True
    except OSError:
        return False


def discover_runtime_adapter(rootfs, config_path, *, log=print,
                             use_support_profile=True,
                             use_runtime_profiles=True) -> dict:
    """Run the existing staged-discovery + adapter-composer steps.

    This is the upstream half of the new-firmware loop.  It returns the
    composed adapter proposal; turning it into an accepted adapter is the
    AutoRepairLoop step.
    """
    from mango.dynamic.staged_discovery import StagedDiscoveryAgent
    from mango.dynamic.discovery_agent import DiscoveryWorkspace
    from mango.dynamic.adapter_composer import AdapterComposer

    config = json.loads(Path(config_path).read_text(encoding="utf-8-sig"))
    workspace = DiscoveryWorkspace(rootfs)
    staged = StagedDiscoveryAgent(config, workspace, log=log).run()
    if staged.get("status") != "facts_extracted":
        return {"status": "fact_stage_failed", "staged": staged}
    if not use_runtime_profiles:
        staged = dict(staged)
        briefing = dict(staged.get("briefing") or {})
        briefing["runtime_profiles"] = []
        staged["briefing"] = briefing
    if use_support_profile:
        try:
            from mango.observation import support_profiles
            profile, _reason = support_profiles.match_profile(rootfs)
            if profile:
                staged = dict(staged)
                staged["support_profile"] = {
                    k: v for k, v in profile.items() if not str(k).startswith("_")}
        except Exception:
            pass
    composed = AdapterComposer(config, workspace, log=log).compose(staged)
    return {"staged": staged, **composed}


def _queued_folders(reports: Path) -> list[Path]:
    from mango.dynamic import auto_batch
    loaded = auto_batch.load_reports(reports)
    endpoints = auto_batch.firmware_endpoints(loaded)
    folders = []
    for folder, report in loaded:
        # Review candidates with an explicit mapped endpoint have no queue in
        # older Study reports, but dynamic validation is how they get
        # confirmed.  A filtered helper is testable only through an endpoint
        # mapped to the handler named in its chain's source location.
        if (report.get("dynamic_queue")
                or auto_batch.review_candidate(report)
                or auto_batch.helper_candidate(report, endpoints)):
            folders.append(folder)
    return folders


def _restart_safe_adapter(adapter: dict, port: int = 80) -> dict:
    """Select the main service action and retain only non-mutating start steps."""
    candidates = []
    for action in (adapter or {}).get("actions") or []:
        steps = action.get("steps") or []
        if not any(step.get("kind") == "start_process" for step in steps):
            continue
        waits_for_port = any(
            step.get("kind") == "wait_port"
            and (step.get("args") or {}).get("port") in (None, port, str(port))
            for step in steps
        )
        candidates.append((waits_for_port, action))
    if not candidates:
        return {"actions": []}
    preferred = [action for waits, action in candidates if waits]
    action = (preferred or [item for _, item in candidates])[-1]
    safe_kinds = {"start_process", "wait_port", "wait_path",
                  "ensure_dummy_interface"}
    steps = [copy.deepcopy(step) for step in action.get("steps") or []
             if step.get("kind") in safe_kinds]
    if not steps:
        return {"actions": []}
    return {"actions": [{"name": "restart_after_crash", "steps": steps}]}


def _terminate_rootfs_service_processes(rootfs, names, log=print) -> list[int]:
    """Kill stale qemu/chroot service processes for one rootfs before restart.

    Accepted adapters may start a daemon plus the HTTP server.  Re-starting
    the adapter without clearing those old processes leaves cfmd/qemu workers
    alive across every report/chain restart and slowly starves the VM.  Only
    process names that the restart action itself starts are cleared.
    """
    if os.name != "posix" or not Path("/proc").is_dir():
        return []
    target = os.path.realpath(str(rootfs))
    wanted = {Path(str(name)).name for name in (names or []) if name}
    if not wanted:
        return []
    killed = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            if os.path.realpath(str(entry / "root")) != target:
                continue
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        argv = [part.decode("utf-8", "replace")
                for part in raw.split(b"\0") if part]
        if not any(Path(arg).name in wanted for arg in argv):
            continue
        try:
            os.kill(int(entry.name), 9)
            killed.append(int(entry.name))
        except OSError:
            continue
    if killed:
        log(f"[new-firmware] cleared old service processes: {killed}")
        time.sleep(0.2)
    return killed


def _restart_accepted_service(adapter: dict, rootfs, host: str, port: int,
                              timeout: float, log=print) -> dict:
    restart_adapter = _restart_safe_adapter(adapter, port=port)
    if not restart_adapter.get("actions"):
        return {"ok": False, "status": "no_restart_steps"}
    service_names = []
    for action in restart_adapter.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") != "start_process":
                continue
            argv = (step.get("args") or {}).get("argv") or []
            if argv:
                service_names.append(Path(str(argv[0])).name)
    _terminate_rootfs_service_processes(rootfs, service_names, log=log)
    try:
        from mango.dynamic import runtime_env
        runtime_env.ensure_proc_mounts(rootfs, log=log)
    except Exception:                                      # noqa: BLE001
        pass
    started = time.monotonic()
    try:
        exe = AdapterExecutor(
            rootfs, timeout=timeout, http_host=host, http_port=port)
        result = exe.run(restart_adapter)
    except Exception as exc:                               # noqa: BLE001
        return {"ok": False, "status": "restart_error",
                "error": f"{type(exc).__name__}: {exc}",
                "elapsed_s": round(time.monotonic() - started, 1)}
    ok = result.get("status") in ("executed", "accepted")
    return {
        "ok": ok,
        "status": result.get("status"),
        "failed_action": result.get("failed_action"),
        "steps": len(restart_adapter["actions"][0].get("steps") or []),
        "elapsed_s": round(time.monotonic() - started, 1),
    }


def _chain_restart_callback(adapter: dict, rootfs, host: str, port: int,
                            timeout: float, binary, service_restarts: list,
                            folder, log=print):
    """Return the callback passed to dynamic_runner for chain-boundary recovery."""
    folder_name = Path(folder).name

    def restart(*, before_chain_index=None, function=None):
        record = _restart_accepted_service(
            adapter, rootfs, host, port, timeout, log=log)
        record.update({
            "scope": "chain",
            "before_folder": folder_name,
            "before_chain_index": before_chain_index,
            "function": function,
        })
        record["service_identity"] = _service_identity_for(
            rootfs, host, port, binary, adapter)
        service_restarts.append(record)
        log(f"[new-firmware] chain restart before {folder_name} "
            f"chain {before_chain_index} {function or ''}: "
            f"{record.get('status')} {record.get('failed_action') or ''}")
        return record

    return restart


def run_new_firmware(rootfs, reports, binary, adapter_path, *, host=None,
                     port=80, arch="mips", timeout=4.0, max_payloads=6,
                     auto_endpoint=True, use_support_profile=True,
                     coverage_feedback=False,
                     capture_log=None,
                     service_identity_gate=False,
                     service_identity_record=False, log=print) -> dict:
    rootfs = str(Path(rootfs).resolve())
    reports = Path(reports)
    adapter = json.loads(Path(adapter_path).read_text(encoding="utf-8-sig"))
    if host is None:
        host, _ = adapter_host_port(adapter, default_port=port)
    exe = AdapterExecutor(
        rootfs, timeout=timeout, http_host=host, http_port=port,
        allowed_host_source_prefixes=(
            ("/usr/bin/qemu-",) + tuple(_host_source_allowlist(adapter))))
    warnings = exe.preflight(adapter)
    if warnings:
        return {"schema": "mango-new-firmware/1", "stage": "preflight_failed",
                "warnings": warnings, "status": "preflight_failed"}
    from mango.dynamic import runtime_env
    runtime_env.ensure_runtime_dirs(rootfs, log=log)
    runtime_env.ensure_proc_mounts(rootfs, log=log)
    runtime_env.ensure_device_mounts(rootfs, log=log)
    started = time.monotonic()
    exe_res = exe.finalize_acceptance(adapter, exe.run(adapter))
    log(f"[new-firmware] adapter: {exe_res.get('status')}")
    if exe_res.get("status") not in ("accepted", "executed"):
        exe.terminate_children()
        exe.cleanup_interfaces()
        return {"schema": "mango-new-firmware/1", "stage": "runtime_failed",
                "status": exe_res.get("status"), "adapter_result": exe_res}
    service_identity = _service_identity_for(
        rootfs, host, port, binary, adapter,
        snapshot=exe_res.get("runtime"))
    auth_pre = _accepted_auth_pre_requests(adapter)
    accepted_auth = _accepted_auth_credential(adapter)
    control_request = _accepted_control_request(adapter)
    firmware_endpoints = auto_batch.firmware_endpoints(
        auto_batch.load_reports(Path(reports)))
    records = []
    coverage_summary = {"enabled": False}
    service_restarts = []
    previous_crash = False
    previous_unverified = False
    try:
        for folder in _queued_folders(reports):
            if records and (previous_crash or previous_unverified
                            or not _service_reachable(
                                host, port, timeout=max(1.0, float(timeout)))):
                reason = ("previous result crashed" if previous_crash
                          else "previous result unverified (possible blocked service)"
                          if previous_unverified else "service unreachable")
                log(f"[new-firmware] {reason} before {folder.name}; "
                    "restarting accepted adapter")
                restart = _restart_accepted_service(
                    adapter, rootfs, host, port, timeout, log=log)
                restart.update({"scope": "report",
                                "before_folder": folder.name})
                restart["service_identity"] = _service_identity_for(
                    rootfs, host, port, binary, adapter)
                service_restarts.append(restart)
                log(f"[new-firmware] restart: {restart.get('status')} "
                    f"{restart.get('failed_action') or ''}")
            report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            function = report.get("function") or folder.name
            log(f"[new-firmware] {function}")
            chain_restart = _chain_restart_callback(
                adapter, rootfs, host, port, timeout, binary,
                service_restarts, folder, log=log)
            result = auto_loop.run_for_folder(
                folder, rootfs=rootfs, host=host, port=port,
                run_dynamic=True, auto_endpoint=auto_endpoint,
                use_support_profile=use_support_profile,
                dynamic_kwargs={
                    "binary": str(Path(binary).resolve()), "arch": arch,
                    "review_queue": True,
                    "caller_queue": True,
                    "firmware_endpoints": firmware_endpoints,
                    "external_service": True, "one_shot": False,
                    "child_signal_monitor": True, "timeout": timeout,
                    "max_payloads": max_payloads,
                    **({"capture_log": str(capture_log)}
                       if capture_log else {}),
                    "chain_restart": chain_restart,
                    "cmd": _dynamic_marker_command(function, rootfs),
                    "check": _dynamic_marker(function),
                    "check_search": True,
                    "short_check": _short_dynamic_marker(function, rootfs),
                    **({"auth": accepted_auth} if accepted_auth else {}),
                    **({"control_request": control_request}
                       if control_request else {}),
                    **({"pre_requests": auth_pre} if auth_pre else {}),
                    **_identity_dynamic_kwargs(
                        rootfs, binary, adapter,
                        gate=service_identity_gate,
                        record=service_identity_record),
                }, log=log)
            record = _record_from_loop(
                folder, function, result,
                use_support_profile=use_support_profile)
            records.append(record)
            verdicts = record.get("dynamic_verdicts") or {}
            previous_crash = bool(verdicts.get("dynamic_crash"))
            previous_unverified = bool(verdicts.get("dynamic_unverified"))
        if coverage_feedback:
            try:
                coverage_summary = _run_coverage_pass(
                    rootfs, Path(reports), records, binary, port=port, log=log)
            except Exception as exc:                       # noqa: BLE001
                coverage_summary = {"enabled": True,
                                    "error": f"{type(exc).__name__}: {exc}"}
                log(f"[new-firmware][coverage] failed: {coverage_summary['error']}")
    finally:
        _cleanup_repaired_service(port, log=log)
        exe.terminate_children()
        exe.cleanup_interfaces()
        _terminate_rootfs_processes(rootfs)
        _cleanup_rootfs_mounts(rootfs)
    positive = [r["function"] for r in records if r.get("status") == "positive"]
    result = {
        "schema": "mango-new-firmware/1",
        "stage": "dynamic_done",
        "status": "dynamic_done",
        "rootfs": rootfs,
        "reports": str(reports),
        "adapter": str(Path(adapter_path)),
        "adapter_status": exe_res.get("status"),
        "auto_endpoint": bool(auto_endpoint),
        "records": records,
        "positive_functions": positive,
        "record_count": len(records),
        "positive_count": len(positive),
        "dynamic_support_profile_enabled": bool(use_support_profile),
        "dynamic_profiles_used": sorted({
            str(r.get("dynamic_profile")) for r in records
            if r.get("dynamic_profile")}),
        "coverage_feedback": coverage_summary,
        "service_identity": service_identity,
        "service_restarts": service_restarts,
        "service_identity_gate": bool(service_identity_gate),
        "service_identity_record": bool(service_identity_record),
        "elapsed_s": round(time.monotonic() - started, 1),
        "note": "No truth supplied: this is a discovery verdict, not recall.",
    }
    return _with_run_conditions(
        result, rootfs=rootfs, binary=binary, arch=arch, host=host, port=port,
        adapter=adapter, use_support_profile=use_support_profile,
        coverage_feedback=coverage_feedback, auto_endpoint=auto_endpoint,
        timeout=timeout, max_payloads=max_payloads, auth_pre=auth_pre,
        records=records, service_identity_gate=service_identity_gate,
        service_identity_record=service_identity_record,
        capture_log=capture_log)


def _stop_port_listeners(port: int, *, timeout: float = 4.0) -> list[int]:
    from mango.dynamic import runtime_env
    killed: list[int] = []
    deadline = time.monotonic() + timeout
    while True:
        pids = runtime_env.listener_pids(port)
        if not pids:
            break
        for pid in pids:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
            else:
                killed.append(pid)
        if time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    return killed


def _cleanup_repaired_service(port: int, log=print) -> None:
    killed = _stop_port_listeners(port)
    if killed:
        log(f"[new-firmware] stopped repaired service listeners: {killed}")
    else:
        log("[new-firmware] cleaned repaired service listeners")


def _run_coverage_pass(rootfs, reports, records, binary, *,
                       port: int = 80, firmagent_candidates: int = 4,
                       firmagent_generations: int = 2,
                       firmagent_max_corpus: int = 6,
                       log=print) -> dict:
    """Run bounded coverage feedback after the live-service initial pass.

    The accepted adapter has prepared /etc, /webroot and cfmd.  Coverage uses
    the generic runtime with those prepared files; it does not load a support
    profile.  This replaces the old auto_loop-only coverage path that was
    skipped whenever an accepted adapter kept the service live.
    """
    from mango.dynamic import dynamic_coverage_feedback, runtime_env

    targets = [r for r in records
               if isinstance(r, dict) and r.get("status") != "positive"]
    summary = {
        "enabled": True,
        "folders_planned": len(targets),
        "folders_skipped_positive": len(records) - len(targets),
        "folders_attempted": 0,
        "positive_functions": [],
        "errors": [],
        "firmagent_candidates": firmagent_candidates,
        "firmagent_generations": firmagent_generations,
    }
    if not targets:
        return summary
    log(f"[new-firmware][coverage] planned {len(targets)} folders "
        f"(skipping {summary['folders_skipped_positive']} initial positives)")
    _cleanup_repaired_service(port, log=log)
    previous_qemu_env = os.environ.get("QEMU_SET_ENV")
    qemu_env = runtime_env.qemu_env(rootfs).get("QEMU_SET_ENV")
    if qemu_env is not None:
        os.environ["QEMU_SET_ENV"] = qemu_env
    cfmd_proc = None
    req = next((item for item in runtime_env.detect_requirements(rootfs)
                if item.get("id") == "cfmd"), None)
    if req and req.get("preload"):
        socket_path = Path(rootfs) / str(
            req.get("wait_socket") or "/var/cfm_socket").lstrip("/")
        if not runtime_env._is_socket(socket_path):
            cfmd_proc, _ = runtime_env.start_cfmd(rootfs, log=log)
    dfilter = auto_loop.infer_dfilter(str(binary))
    try:
        for record in targets:
            folder = Path(reports) / str(record.get("folder") or "")
            if not (folder / "dynamic.json").is_file():
                summary["errors"].append({
                    "folder": record.get("folder"),
                    "error": "no dynamic.json for coverage feedback",
                })
                continue
            record["coverage_attempted"] = True
            try:
                coverage = dynamic_coverage_feedback.run_for_folder(
                    folder, dfilter=dfilter, max_rounds=4,
                    include_known_positive=True,
                    sink_categories=("bof",), prioritize=True,
                    firmagent_candidates=firmagent_candidates,
                    firmagent_generations=firmagent_generations,
                    firmagent_max_corpus=firmagent_max_corpus, log=log)
            except Exception as exc:                       # noqa: BLE001
                record["coverage_error"] = f"{type(exc).__name__}: {exc}"
                summary["errors"].append({
                    "folder": record.get("folder"),
                    "error": record["coverage_error"],
                })
                log(f"[new-firmware][coverage] {record.get('function')}: "
                    f"{record['coverage_error']}")
                continue
            summary["folders_attempted"] += 1
            record["coverage_ran"] = True
            positive = []
            for chain in coverage.get("positive_chains") or []:
                positive.append({
                    "chain_index": chain.get("chain_index"),
                    "function": chain.get("function") or record.get("function"),
                    "verdict": "coverage_crash",
                    "source": "coverage_feedback",
                })
            record["coverage_positive_chains"] = positive
            if positive:
                record["positive_chains"] = list(
                    record.get("positive_chains") or []) + positive
                record["status"] = "positive"
                summary["positive_functions"].append(record.get("function"))
    finally:
        if cfmd_proc is not None:
            runtime_env.stop_process(cfmd_proc)
        if previous_qemu_env is None:
            os.environ.pop("QEMU_SET_ENV", None)
        else:
            os.environ["QEMU_SET_ENV"] = previous_qemu_env
    return summary


def run_new_firmware_with_repair(rootfs, reports, binary, staged_path,
                                 adapter_path, *, host=None, port=80,
                                 arch="mips", timeout=4.0, max_payloads=6,
                                 auto_endpoint=True, chat=None, max_rounds=1,
                                 acceptance=None, repair_max_tokens=3000,
                                 use_support_profile=True,
                                 coverage_feedback=False,
                                 capture_log=None,
                                 init_runtime_probe=True,
                                 init_probe_timeout=8.0,
                                 init_probe_settle=2.0,
                                 init_probe_max_commands=8,
                                 init_probe_wait_timeout=20.0,
                                 service_identity_gate=False,
                                 service_identity_record=False,
                                 log=print) -> dict:
    """Run AutoRepairLoop on the initial adapter, then the dynamic loop.

    For an accepted adapter the first attempt succeeds without any LLM call.
    Otherwise ``chat`` is called with repair messages by AutoRepairLoop.
    """
    from mango.dynamic.repair_loop import AutoRepairLoop
    from mango.dynamic import auto_loop

    staged = json.loads(Path(staged_path).read_text(encoding="utf-8"))
    adapter = json.loads(Path(adapter_path).read_text(encoding="utf-8-sig"))

    def unavailable_chat(*_args, **_kwargs):
        raise RuntimeError("online repair chat is not configured in this runner")

    started = time.monotonic()
    _cleanup_rootfs_mounts(rootfs)
    loop = AutoRepairLoop(
        rootfs, staged, adapter, chat or unavailable_chat,
        max_rounds=max_rounds, max_tokens=repair_max_tokens, log=log,
        acceptance=acceptance or adapter.get("acceptance"),
        init_runtime_probe=init_runtime_probe,
        init_probe_timeout=init_probe_timeout,
        init_probe_settle=init_probe_settle,
        init_probe_max_commands=init_probe_max_commands,
        init_probe_wait_timeout=init_probe_wait_timeout,
        service_binaries=service_binary_paths(rootfs, binary))
    repaired = loop.run()
    log(f"[new-firmware] AutoRepairLoop: {repaired.get('status')}")
    if repaired.get("status") != "accepted":
        return {
            "schema": "mango-new-firmware/1", "stage": "runtime_repair_failed",
            "status": "runtime_repair_failed",
            "init_runtime_probe": _latest_init_probe(repaired),
            "runtime_repair": {k: repaired.get(k) for k in
                               ("status", "rounds", "elapsed_s",
                                "repair_history", "trace")},
        }
    accepted_adapter = repaired.get("adapter") or adapter
    if host is None:
        host, _ = adapter_host_port(accepted_adapter, default_port=port)
    service_identity = _service_identity_for(
        rootfs, host, port, binary, accepted_adapter)
    auth_pre = _accepted_auth_pre_requests(accepted_adapter)
    accepted_auth = _accepted_auth_credential(accepted_adapter)
    control_request = _accepted_control_request(accepted_adapter)
    firmware_endpoints = auto_batch.firmware_endpoints(
        auto_batch.load_reports(Path(reports)))
    records = []
    coverage_summary = {"enabled": False}
    service_restarts = []
    previous_crash = False
    previous_unverified = False
    try:
        for folder in _queued_folders(Path(reports)):
            if records and (previous_crash or previous_unverified
                            or not _service_reachable(
                                host, port, timeout=max(1.0, float(timeout)))):
                reason = ("previous result crashed" if previous_crash
                          else "previous result unverified (possible blocked service)"
                          if previous_unverified else "service unreachable")
                log(f"[new-firmware] {reason} before {folder.name}; "
                    "restarting accepted adapter")
                restart = _restart_accepted_service(
                    accepted_adapter, rootfs, host, port, timeout, log=log)
                restart.update({"scope": "report",
                                "before_folder": folder.name})
                restart["service_identity"] = _service_identity_for(
                    rootfs, host, port, binary, accepted_adapter)
                service_restarts.append(restart)
                log(f"[new-firmware] restart: {restart.get('status')} "
                    f"{restart.get('failed_action') or ''}")
            report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            function = report.get("function") or folder.name
            log(f"[new-firmware] {function}")
            chain_restart = _chain_restart_callback(
                accepted_adapter, rootfs, host, port, timeout, binary,
                service_restarts, folder, log=log)
            result = auto_loop.run_for_folder(
                folder, rootfs=str(Path(rootfs).resolve()), host=host, port=port,
                run_dynamic=True, auto_endpoint=auto_endpoint,
                use_support_profile=use_support_profile,
                dynamic_kwargs={
                    "binary": str(Path(binary).resolve()), "arch": arch,
                    "review_queue": True,
                    "caller_queue": True,
                    "firmware_endpoints": firmware_endpoints,
                    "external_service": True, "one_shot": False,
                    "child_signal_monitor": True, "timeout": timeout,
                    "max_payloads": max_payloads,
                    **({"capture_log": str(capture_log)}
                       if capture_log else {}),
                    "chain_restart": chain_restart,
                    "cmd": _dynamic_marker_command(function, rootfs),
                    "check": _dynamic_marker(function),
                    "check_search": True,
                    "short_check": _short_dynamic_marker(function, rootfs),
                    **({"auth": accepted_auth} if accepted_auth else {}),
                    **({"control_request": control_request}
                       if control_request else {}),
                    **({"pre_requests": auth_pre} if auth_pre else {}),
                    **_identity_dynamic_kwargs(
                        rootfs, binary, accepted_adapter,
                        gate=service_identity_gate,
                        record=service_identity_record),
                }, log=log)
            record = _record_from_loop(
                folder, function, result,
                use_support_profile=use_support_profile)
            records.append(record)
            verdicts = record.get("dynamic_verdicts") or {}
            previous_crash = bool(verdicts.get("dynamic_crash"))
            previous_unverified = bool(verdicts.get("dynamic_unverified"))
        if coverage_feedback:
            try:
                coverage_summary = _run_coverage_pass(
                    rootfs, Path(reports), records, binary, port=port, log=log)
            except Exception as exc:                       # noqa: BLE001
                coverage_summary = {"enabled": True,
                                    "error": f"{type(exc).__name__}: {exc}"}
                log(f"[new-firmware][coverage] failed: {coverage_summary['error']}")
    finally:
        _cleanup_repaired_service(port, log=log)
        _terminate_rootfs_processes(rootfs)
        for action in accepted_adapter.get("actions") or []:
            for step in action.get("steps") or []:
                if step.get("kind") == "ensure_dummy_interface":
                    name = (step.get("args") or {}).get("name")
                    if name:
                        subprocess.run(["ip", "link", "del", str(name)],
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
        _cleanup_rootfs_mounts(rootfs)
    positive = [r["function"] for r in records if r.get("status") == "positive"]
    result = {
        "schema": "mango-new-firmware/1",
        "stage": "dynamic_done",
        "status": "dynamic_done",
        "runtime_repair": {"status": repaired.get("status"),
                           "rounds": repaired.get("rounds"),
                           "elapsed_s": repaired.get("elapsed_s")},
        "accepted_adapter": accepted_adapter,
        "rootfs": str(Path(rootfs).resolve()),
        "reports": str(Path(reports)),
        "auto_endpoint": bool(auto_endpoint),
        "records": records,
        "positive_functions": positive,
        "record_count": len(records),
        "positive_count": len(positive),
        "dynamic_support_profile_enabled": bool(use_support_profile),
        "dynamic_profiles_used": sorted({
            str(r.get("dynamic_profile")) for r in records
            if r.get("dynamic_profile")}),
        "coverage_feedback": coverage_summary,
        "init_runtime_probe": _latest_init_probe(repaired),
        "service_identity": service_identity,
        "service_restarts": service_restarts,
        "service_identity_gate": bool(service_identity_gate),
        "service_identity_record": bool(service_identity_record),
        "elapsed_s": round(time.monotonic() - started, 1),
        "note": "No truth supplied: this is a discovery verdict, not recall.",
    }
    return _with_run_conditions(
        result, rootfs=str(Path(rootfs).resolve()), binary=binary, arch=arch,
        host=host, port=port, adapter=accepted_adapter,
        use_support_profile=use_support_profile,
        coverage_feedback=coverage_feedback, auto_endpoint=auto_endpoint,
        timeout=timeout, max_payloads=max_payloads, auth_pre=auth_pre,
        records=records, service_identity_gate=service_identity_gate,
        service_identity_record=service_identity_record,
        capture_log=capture_log,
        init_probe={
            "timeout": init_probe_timeout,
            "settle": init_probe_settle,
            "max_commands": init_probe_max_commands,
            "wait_timeout": init_probe_wait_timeout,
        })


def run_new_firmware_live(rootfs, reports, binary, adapter_path, *,
                          host=None, port=80, arch="mips",
                          timeout=4.0, max_payloads=6, auto_endpoint=True,
                          use_support_profile=True, coverage_feedback=False,
                          capture_log=None,
                          service_identity_gate=False,
                          service_identity_record=False, log=print) -> dict:
    """Run dynamic validation against the service an accepted adapter left live."""
    rootfs = str(Path(rootfs).resolve())
    reports = Path(reports)
    adapter = json.loads(Path(adapter_path).read_text(encoding="utf-8-sig"))
    if host is None:
        host, _ = adapter_host_port(adapter, default_port=port)
    if not _service_reachable(host, port, timeout):
        return {
            "schema": "mango-new-firmware/1",
            "stage": "dynamic_precondition_failed",
            "status": "service_unreachable",
            "host": host,
            "port": port,
            "note": "do not count an unreachable service as dynamic_unverified",
        }
    service_identity = _service_identity_for(
        rootfs, host, port, binary, adapter)
    started = time.monotonic()
    auth_pre = _accepted_auth_pre_requests(adapter)
    accepted_auth = _accepted_auth_credential(adapter)
    control_request = _accepted_control_request(adapter)
    firmware_endpoints = auto_batch.firmware_endpoints(
        auto_batch.load_reports(Path(reports)))
    records = []
    coverage_summary = {"enabled": False}
    service_restarts = []
    previous_crash = False
    previous_unverified = False
    try:
        for folder in _queued_folders(reports):
            # A crashing payload can take the worker down a moment after the
            # port check succeeded.  Always restart after a crash result, not
            # only after a failed reachability probe, so the next folder never
            # runs against a dying service.
            if records and (previous_crash or previous_unverified
                            or not _service_reachable(
                                host, port, timeout=max(1.0, float(timeout)))):
                reason = ("previous result crashed" if previous_crash
                          else "previous result unverified (possible blocked service)"
                          if previous_unverified else "service unreachable")
                log(f"[new-firmware] {reason} before {folder.name}; "
                    "restarting accepted adapter")
                restart = _restart_accepted_service(
                    adapter, rootfs, host, port, timeout, log=log)
                restart.update({"scope": "report",
                                "before_folder": folder.name})
                restart["service_identity"] = _service_identity_for(
                    rootfs, host, port, binary, adapter)
                service_restarts.append(restart)
                log(f"[new-firmware] restart: {restart.get('status')} "
                    f"{restart.get('failed_action') or ''}")
            report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            function = report.get("function") or folder.name
            log(f"[new-firmware] {function}")
            chain_restart = _chain_restart_callback(
                adapter, rootfs, host, port, timeout, binary,
                service_restarts, folder, log=log)
            result = auto_loop.run_for_folder(
                folder, rootfs=rootfs, host=host, port=port,
                run_dynamic=True, auto_endpoint=auto_endpoint,
                use_support_profile=use_support_profile,
                dynamic_kwargs={
                    "binary": str(Path(binary).resolve()), "arch": arch,
                    "review_queue": True,
                    "caller_queue": True,
                    "firmware_endpoints": firmware_endpoints,
                    "external_service": True, "one_shot": False,
                    "child_signal_monitor": True, "timeout": timeout,
                    "max_payloads": max_payloads,
                    **({"capture_log": str(capture_log)}
                       if capture_log else {}),
                    "chain_restart": chain_restart,
                    "cmd": _dynamic_marker_command(function, rootfs),
                    "check": _dynamic_marker(function),
                    "check_search": True,
                    "short_check": _short_dynamic_marker(function, rootfs),
                    **({"auth": accepted_auth} if accepted_auth else {}),
                    **({"control_request": control_request}
                       if control_request else {}),
                    **({"pre_requests": auth_pre} if auth_pre else {}),
                    **_identity_dynamic_kwargs(
                        rootfs, binary, adapter,
                        gate=service_identity_gate,
                        record=service_identity_record),
                }, log=log)
            record = _record_from_loop(
                folder, function, result,
                use_support_profile=use_support_profile)
            records.append(record)
            verdicts = record.get("dynamic_verdicts") or {}
            previous_crash = bool(verdicts.get("dynamic_crash"))
            previous_unverified = bool(verdicts.get("dynamic_unverified"))
        if coverage_feedback:
            try:
                coverage_summary = _run_coverage_pass(
                    rootfs, reports, records, binary, port=port, log=log)
            except Exception as exc:                       # noqa: BLE001
                coverage_summary = {"enabled": True,
                                    "error": f"{type(exc).__name__}: {exc}"}
                log(f"[new-firmware][coverage] failed: {coverage_summary['error']}")
    finally:
        _cleanup_repaired_service(port, log=log)
        _terminate_rootfs_processes(rootfs)
        for action in adapter.get("actions") or []:
            for step in action.get("steps") or []:
                if step.get("kind") == "ensure_dummy_interface":
                    name = (step.get("args") or {}).get("name")
                    if name:
                        subprocess.run(["ip", "link", "del", str(name)],
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
        _cleanup_rootfs_mounts(rootfs)
    positive = [r["function"] for r in records if r.get("status") == "positive"]
    result = {
        "schema": "mango-new-firmware/1",
        "stage": "dynamic_done",
        "status": "dynamic_done",
        "rootfs": rootfs,
        "reports": str(reports),
        "adapter": str(Path(adapter_path)),
        "adapter_status": "assumed_live",
        "auto_endpoint": bool(auto_endpoint),
        "records": records,
        "positive_functions": positive,
        "record_count": len(records),
        "positive_count": len(positive),
        "dynamic_support_profile_enabled": bool(use_support_profile),
        "dynamic_profiles_used": sorted({
            str(r.get("dynamic_profile")) for r in records
            if r.get("dynamic_profile")}),
        "coverage_feedback": coverage_summary,
        "service_identity": service_identity,
        "service_identity_gate": bool(service_identity_gate),
        "service_identity_record": bool(service_identity_record),
        "service_restarts": service_restarts,
        "elapsed_s": round(time.monotonic() - started, 1),
        "note": "No truth supplied: this is a discovery verdict, not recall.",
    }
    return _with_run_conditions(
        result, rootfs=rootfs, binary=binary, arch=arch, host=host, port=port,
        adapter=adapter, use_support_profile=use_support_profile,
        coverage_feedback=coverage_feedback, auto_endpoint=auto_endpoint,
        timeout=timeout, max_payloads=max_payloads, auth_pre=auth_pre,
        records=records, service_identity_gate=service_identity_gate,
        service_identity_record=service_identity_record,
        capture_log=capture_log)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rootfs", required=True)
    p.add_argument("--reports", required=True)
    p.add_argument("--binary", required=True)
    p.add_argument("--adapter", required=True,
                   help="accepted runtime adapter JSON from AdapterComposer/AutoRepairLoop")
    p.add_argument("--staged",
                   help="staged facts JSON: use AutoRepairLoop first (initial adapter may be proposed)")
    p.add_argument("--assume-live", action="store_true",
                   help="accepted adapter already started the service; only run auto_loop")
    p.add_argument("--host", default=None,
                   help="default: infer from the accepted adapter's wait_port/request host")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--arch", default="mips")
    p.add_argument("--timeout", type=float, default=4.0)
    p.add_argument("--max-payloads", type=int, default=6)
    p.add_argument("--no-auto-endpoint", action="store_true")
    p.add_argument("--no-support-profile", action="store_true",
                   help="disable support-profile defaults in dynamic/auto_loop")
    p.add_argument("--coverage-feedback", action="store_true",
                   help="run bounded coverage feedback after the live pass")
    p.add_argument("--no-init-runtime-probe", action="store_true",
                   help="disable the Firmwell-style init probe after an adapter failure")
    p.add_argument("--init-probe-timeout", type=float, default=8.0)
    p.add_argument("--init-probe-settle", type=float, default=2.0)
    p.add_argument("--init-probe-max-commands", type=int, default=8)
    p.add_argument("--init-probe-wait-timeout", type=float, default=20.0)
    p.add_argument("--service-identity-gate", action="store_true",
                   help="block each dynamic request unless the live listener matches expected services")
    p.add_argument("--service-identity-record", action="store_true",
                   help="record per-request listener identity without blocking")
    p.add_argument("--capture-log", default=None,
                   help="capture target service stdout/stderr to this host path")
    p.add_argument("--out", default="runs/new-firmware-result.json")
    args = p.parse_args(argv)
    use_support_profile = not args.no_support_profile
    if args.assume_live:
        result = run_new_firmware_live(
            args.rootfs, args.reports, args.binary, args.adapter,
            host=args.host, port=args.port, arch=args.arch, timeout=args.timeout,
            max_payloads=args.max_payloads,
            auto_endpoint=not args.no_auto_endpoint,
            use_support_profile=use_support_profile,
            coverage_feedback=args.coverage_feedback,
            capture_log=args.capture_log,
            service_identity_gate=args.service_identity_gate,
            service_identity_record=args.service_identity_record)
    elif args.staged:
        result = run_new_firmware_with_repair(
            args.rootfs, args.reports, args.binary, args.staged, args.adapter,
            host=args.host, port=args.port, arch=args.arch, timeout=args.timeout,
            max_payloads=args.max_payloads,
            auto_endpoint=not args.no_auto_endpoint,
            use_support_profile=use_support_profile,
            coverage_feedback=args.coverage_feedback,
            capture_log=args.capture_log,
            init_runtime_probe=not args.no_init_runtime_probe,
            init_probe_timeout=args.init_probe_timeout,
            init_probe_settle=args.init_probe_settle,
            init_probe_max_commands=args.init_probe_max_commands,
            init_probe_wait_timeout=args.init_probe_wait_timeout,
            service_identity_gate=args.service_identity_gate,
            service_identity_record=args.service_identity_record)
    else:
        result = run_new_firmware(
            args.rootfs, args.reports, args.binary, args.adapter,
            host=args.host, port=args.port, arch=args.arch, timeout=args.timeout,
            max_payloads=args.max_payloads,
            auto_endpoint=not args.no_auto_endpoint,
            use_support_profile=use_support_profile,
            coverage_feedback=args.coverage_feedback,
            capture_log=args.capture_log,
            service_identity_gate=args.service_identity_gate,
            service_identity_record=args.service_identity_record)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    print("=" * 64)
    print(f"stage: {result['stage']}  records: {result.get('record_count')}  "
          f"positive: {result.get('positive_count')}")
    print("positive functions: " + (", ".join(result.get("positive_functions") or []) or "无"))
    print("note: " + result.get("note", ""))
    print(f"result: {out}")
    print("=" * 64)
    return 0 if result.get("stage") == "dynamic_done" else 1


if __name__ == "__main__":
    raise SystemExit(main())

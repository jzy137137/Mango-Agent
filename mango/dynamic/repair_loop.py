"""Automated execute -> structured failure -> DeepSeek repair loop."""
from __future__ import annotations

import json
import time
import copy
import hashlib
import os
import re
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from mango.dynamic.adapter_composer import SYSTEM_PROMPT
from mango.dynamic.analyst_roles import diagnose_fault
from mango.dynamic.adapter_executor import (
    AdapterExecutor, cleanup_new_sysv_shm, sysv_shm_ids,
)
from mango.dynamic.discovery_agent import validate_adapter
from mango.dynamic.init_runtime import (
    compact_result as compact_init_runtime, run_with_snapshot,
)
from mango.dynamic.init_runtime_blockers import deterministic_init_steps
from mango.dynamic.runtime_agent import (
    DirectorySnapshot, RuntimeAgentError, extract_json_object,
)
from mango.dynamic.runtime_blockers import extract_runtime_blockers
from mango.dynamic.runtime_interventions import prompt_digest
from mango.dynamic.runtime_probe_agent import probe_runtime_profile
from mango.dynamic.repair_knowledge import RepairKnowledge
from mango.analysis import login_request_hints as login_hints


def _briefing_compact(staged: dict) -> dict:
    b = staged.get("briefing", {})
    credential_hints = {}
    for line in b.get("nvram_admin_lines", []):
        if "=" in line:
            key, value = line.split("=", 1)
            if "admin" in key.lower() or "user" in key.lower():
                credential_hints[key.strip()] = value.strip()
    return {
        "network_host_hints": b.get("network_host_hints", [])[:20],
        "dangling_symlinks": b.get("dangling_symlinks", [])[:25],
        "system_defaults_admin_lines": b.get("system_defaults_admin_lines", []),
        "jnap_action_urls": b.get("jnap_action_urls", [])[:20],
        "rc_scripts": b.get("rc_scripts", []),
        "inittab_lines": b.get("inittab_lines", []),
        "startup_candidates": b.get("startup_candidates", []),
        "runtime_profiles": b.get("runtime_profiles", []),
        "binary_http_hints": [
            {"path": h.get("path"), "text": str(h.get("text", ""))[:200]}
            for h in b.get("binary_http_hints", [])[:20]
        ],
        "elf_arch_hints": b.get("elf_arch_hints", []),
        "nvram_admin_lines": b.get("nvram_admin_lines", []),
        "nvram_network_lines": b.get("nvram_network_lines", []),
        "credential_hints": credential_hints,
        "login_page_candidates": b.get("login_page_candidates", []),
        "login_form_hints": b.get("login_form_hints", []),
        "login_request_hints": b.get("login_request_hints", []),
    }


def failure_signature(result: dict) -> str:
    """Stable, compact signature for a failed attempt (repair-history dedupe)."""
    hist = result.get("history") or []
    last = hist[-1] if hist else {}
    step = last.get("step") or {}
    detail = last.get("error") or ""
    rr = last.get("result")
    if not detail and isinstance(rr, dict):
        detail = str(rr.get("stderr") or rr.get("error") or rr.get("output") or "")
    if not detail and rr is not None:
        detail = str(rr)
    if not detail:
        warnings = result.get("warnings") or []
        detail = str(warnings[0]) if warnings else ""
    return json.dumps({
        "status": result.get("status"),
        "failed_action": result.get("failed_action"),
        "step_kind": step.get("kind"),
        "detail": detail[:300],
    }, ensure_ascii=False, sort_keys=True)


def _probe_asset_roots_from_env() -> list[Path]:
    raw = os.environ.get("MANGO_PROBE_ASSET_ROOTS", "")
    return [Path(part.strip()) for part in raw.split(os.pathsep)
            if part.strip()]


def runtime_probe_for_failure(rootfs, staged: dict, result: dict, *,
                              asset_roots=None) -> dict | None:
    """Turn a failed attempt into a compact, auditable runtime-probe proposal.

    The probe is deterministic rootfs inspection.  It runs only when the last
    attempt produced concrete blockers, and the result is explicitly marked as
    an unverified candidate rather than acceptance evidence.
    """
    if not rootfs or not Path(rootfs).is_dir():
        return None
    diagnosis = diagnose_fault(result)
    if not diagnosis.get("blockers"):
        return None
    briefing = dict(staged.get("briefing") or {})
    if staged.get("service_script"):
        briefing["service_script"] = staged["service_script"]
    try:
        out = probe_runtime_profile(
            rootfs, briefing, result,
            asset_roots if asset_roots is not None
            else _probe_asset_roots_from_env())
    except Exception:                                       # noqa: BLE001
        return None
    if out.get("status") != "profile_proposed":
        return None
    profile = out.get("profile") or {}
    return {
        "status": "profile_proposed",
        "id": profile.get("id"),
        "source": profile.get("source"),
        "trigger": {
            "fault_types": diagnosis.get("fault_types") or [],
            "specialist": diagnosis.get("specialist"),
            "blockers": (diagnosis.get("blockers") or [])[:8],
        },
        "evidence": (out.get("evidence") or [])[:20],
        "probe_steps": (profile.get("probe_steps") or [])[:40],
        "notes": (profile.get("notes") or [])[:20],
        "host_assets": (profile.get("host_assets") or [])[:20],
        "caveat": "deterministic rootfs-derived candidates; "
                  "not verified ground truth",
    }


def _norm_hex(value) -> str:
    return str(value or "").replace(" ", "").replace(":", "").lower()


def _norm_offset(value):
    try:
        return str(int(str(value), 0))
    except (TypeError, ValueError):
        return str(value or "")


def _probe_step_key(step: dict):
    kind = str(step.get("kind") or "")
    args = step.get("args") or {}
    if kind == "ensure_dummy_interface":
        return kind, str(args.get("name") or ""), str(args.get("cidr") or "")
    if kind == "patch_file":
        return (kind, str(args.get("path") or ""),
                _norm_offset(args.get("offset")), _norm_hex(args.get("hex")))
    if kind == "write_text":
        return kind, str(args.get("path") or ""), str(args.get("text") or "")
    if kind == "start_process":
        return kind, tuple(str(x) for x in (args.get("argv") or []))
    if kind == "wait_port":
        return (kind, str(args.get("host") or ""),
                str(args.get("port") or ""))
    if kind == "wait_path":
        return kind, str(args.get("path") or "")
    return None


def probe_adoption_gaps(probe_steps, adapter: dict) -> list[dict]:
    """Critical deterministic probe steps absent from the current adapter.

    copy_tree/copy_file/http_request candidates are intentionally not treated
    as mandatory; the model may choose equivalent requests. Dependency
    startup, interface, device files, binary patches and service waits are
    structural and should not silently disappear.
    """
    present = set()
    for action in (adapter or {}).get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") == "http_request":
                continue
            key = _probe_step_key(step)
            if key:
                present.add(key)
    critical_kinds = {"ensure_dummy_interface", "patch_file", "write_text",
                      "start_process", "wait_port", "wait_path"}
    gaps = []
    seen = set()
    for step in probe_steps or []:
        kind = str(step.get("kind") or "")
        if kind not in critical_kinds:
            continue
        args = step.get("args") or {}
        if kind == "write_text" and not str(
                args.get("path") or "").startswith("/dev/"):
            continue
        key = _probe_step_key(step)
        if key is None or key in present or key in seen:
            continue
        seen.add(key)
        gaps.append(step)
    return gaps[:12]


def _unique_action_name(actions: list[dict], base: str) -> str:
    names = {str(a.get("name") or "") for a in actions if isinstance(a, dict)}
    if base not in names:
        return base
    index = 2
    while f"{base}_{index}" in names:
        index += 1
    return f"{base}_{index}"


def apply_probe_critical_steps(adapter: dict, missing_steps) -> tuple[dict, dict]:
    """Deterministically merge structural probe gaps after a no-op model repair."""
    steps = [copy.deepcopy(step) for step in (missing_steps or [])
             if isinstance(step, dict)]
    if not steps:
        return adapter, {"applied": 0, "reason": "no missing critical steps"}
    actions = [copy.deepcopy(action) for action in
               ((adapter or {}).get("actions") or [])]
    start_indexes = [
        index for index, action in enumerate(actions)
        if any(step.get("kind") == "start_process"
               for step in (action.get("steps") or []))
    ]
    if not start_indexes:
        return adapter, {"applied": 0, "reason": "no existing start_process action"}
    main_index = max(start_indexes)
    main_action = actions[main_index].get("name")
    before = [step for step in steps if step.get("kind") != "wait_port"]
    after = [step for step in steps if step.get("kind") == "wait_port"]
    new_actions = list(actions)
    if before:
        name = _unique_action_name(new_actions, "probe_critical_steps")
        new_actions.insert(main_index, {
            "name": name,
            "description": "Apply deterministic runtime-probe structural steps "
                           "before the main service starts.",
            "preconditions": [],
            "effect": "probe missing critical steps applied",
            "steps": before,
            "evidence": [],
        })
        main_index += 1
    if after:
        name = _unique_action_name(new_actions, "probe_wait_for_http")
        new_actions.insert(main_index + 1, {
            "name": name,
            "description": "Wait for the HTTP service after its main start step.",
            "preconditions": [],
            "effect": "HTTP service reachability wait applied",
            "steps": after,
            "evidence": [],
        })
    new_adapter = dict(adapter or {})
    new_adapter["actions"] = new_actions
    meta = {
        "applied": len(before) + len(after),
        "before_main_start": len(before),
        "after_main_start": len(after),
        "main_action": main_action,
        "kinds": [str(step.get("kind") or "") for step in steps],
    }
    return new_adapter, meta


def _copy_host_destination(step: dict):
    if not isinstance(step, dict) or step.get("kind") != "copy_host_file":
        return None
    args = step.get("args") or {}
    destination = args.get("dst")
    return str(destination) if destination else None


def apply_runtime_asset_steps(adapter: dict, probe: dict | None) -> tuple[dict, dict]:
    """Deterministically apply audited runtime-probe host assets and env.

    This is intentionally narrower than LLM repair: it copies only the probe's
    explicit host_assets and merges its explicit start_process environment
    (for example QEMU_SET_ENV=LD_PRELOAD=...).  Without asset roots the probe
    emits no host_assets, so this function is a no-op.
    """
    probe = probe if isinstance(probe, dict) else {}
    actions = [copy.deepcopy(action) for action in
               ((adapter or {}).get("actions") or [])]
    existing_destinations = {
        _copy_host_destination(step)
        for action in actions
        for step in (action.get("steps") or [])
        if _copy_host_destination(step)
    }
    new_assets: list[dict] = []
    for item in probe.get("host_assets") or []:
        if not isinstance(item, dict):
            continue
        src = item.get("src")
        dst = item.get("dst")
        if not src or not dst or str(dst) in existing_destinations:
            continue
        new_assets.append({"kind": "copy_host_file",
                           "args": {"src": str(src), "dst": str(dst)}})
        existing_destinations.add(str(dst))

    env_updates: list[dict] = []
    for probe_step in probe.get("probe_steps") or []:
        if not isinstance(probe_step, dict) or \
                probe_step.get("kind") != "start_process":
            continue
        probe_args = probe_step.get("args") or {}
        probe_env = probe_args.get("env") or {}
        if not isinstance(probe_env, dict) or not probe_env:
            continue
        argv = [str(item) for item in (probe_args.get("argv") or [])]
        if not argv:
            continue
        for action in actions:
            for step in action.get("steps") or []:
                if not isinstance(step, dict) or \
                        step.get("kind") != "start_process":
                    continue
                args = step.setdefault("args", {})
                step_argv = [str(item) for item in (args.get("argv") or [])]
                if step_argv != argv:
                    continue
                env = args.get("env")
                if not isinstance(env, dict):
                    env = {}
                    args["env"] = env
                changed = {}
                for key, value in probe_env.items():
                    if env.get(key) != value:
                        env[key] = value
                        changed[key] = value
                if changed:
                    env_updates.append({"argv": argv, "env": changed})

    copied = 0
    if new_assets:
        start_indexes = [
            index for index, action in enumerate(actions)
            if any(step.get("kind") == "start_process"
                   for step in (action.get("steps") or []))
        ]
        if start_indexes:
            new_assets = list(new_assets)
            name = _unique_action_name(actions, "runtime_probe_assets")
            actions.insert(max(start_indexes), {
                "name": name,
                "description": "Apply audited runtime-probe host assets before "
                               "the main service starts.",
                "preconditions": [],
                "effect": "runtime-probe host assets copied",
                "steps": new_assets,
                "evidence": [],
            })
            copied = len(new_assets)
        else:
            new_assets = []
    applied = copied + len(env_updates)
    if not applied:
        return adapter, {
            "applied": 0, "reason": "no runtime probe host assets/env",
            "asset_copies": [], "env_updates": [],
        }
    updated = dict(adapter or {})
    updated["actions"] = actions
    return updated, {
        "applied": applied,
        "asset_copies": new_assets,
        "env_updates": env_updates,
        "source": "runtime_probe.host_assets",
        "assistance": "runtime-assisted host assets were required",
        "note": "deterministic runtime asset/env intervention before LLM repair",
    }


_JS_REDIRECT_RE = re.compile(
    r'''(?:document\.)?location(?:\s*\.\s*href)?\s*=\s*['"]([^'"]+)['"]'''
    r'''|location\s*\.\s*replace\s*\(\s*['"]([^'"]+)['"]''', re.I)


def _last_js_redirect(result: dict) -> dict | None:
    for item in reversed(result.get("history") or []):
        if (item.get("step") or {}).get("kind") != "http_request":
            continue
        response = item.get("result") or {}
        body = str(response.get("body") or "") if isinstance(response, dict) else ""
        if not body:
            continue
        match = _JS_REDIRECT_RE.search(body)
        if not match:
            continue
        target = match.group(1) or match.group(2) or ""
        args = (item.get("step") or {}).get("args") or {}
        host = str(args.get("host") or "127.0.0.1")
        port = int(args.get("port") or 80)
        parsed = urlsplit(urljoin(f"http://{host}:{port}/", target))
        if parsed.scheme not in ("http", "https"):
            continue
        if parsed.hostname and parsed.hostname != host:
            continue
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        if not path.startswith("/"):
            path = "/" + path
        return {"path": path, "host": host, "port": port,
                "target": target, "source_action": item.get("action")}
    return None


def apply_acceptance_redirect_fallback(adapter: dict,
                                        result: dict) -> tuple[dict, dict]:
    if result.get("status") != "acceptance_failed":
        return adapter, {"applied": 0, "reason": "not acceptance_failed"}
    redirect = _last_js_redirect(result)
    if not redirect:
        return adapter, {"applied": 0, "reason": "no JS redirect target"}
    actions = [copy.deepcopy(action) for action in
               ((adapter or {}).get("actions") or [])]
    last_http = None
    for action in actions:
        for step in action.get("steps") or []:
            if step.get("kind") == "http_request":
                last_http = step
    if last_http:
        args = last_http.get("args") or {}
        if (str(args.get("method") or "GET").upper() == "GET"
                and str(args.get("path") or "") == redirect["path"]):
            return adapter, {"applied": 0, "reason": "redirect already requested"}
    name = _unique_action_name(actions, "probe_follow_login_redirect")
    actions.append({
        "name": name,
        "description": "Follow the JS login redirect observed in the last HTTP response.",
        "preconditions": [],
        "effect": "authenticated redirect target requested",
        "steps": [{"kind": "http_request", "args": {
            "method": "GET", "path": redirect["path"], "port": redirect["port"],
            "host": redirect["host"], "headers": {}, "body": "", "auth": None,
        }}],
        "evidence": [],
    })
    new_adapter = dict(adapter or {})
    new_adapter["actions"] = actions
    return new_adapter, {
        "applied": 1, "action": name, "path": redirect["path"],
        "target": redirect["target"],
        "source_action": redirect.get("source_action"),
    }


_LOGIN_PATH_RE = re.compile(r"login|logon|signin|auth", re.I)


def _staged_login_hints(staged: dict) -> list[dict]:
    briefing = (staged or {}).get("briefing") or {}
    return [item for item in (briefing.get("login_request_hints") or [])
            if isinstance(item, dict)]


def _find_empty_login_post(adapter: dict):
    """Return (action index, step index, action, step) for an empty POST."""
    for ai, action in enumerate((adapter or {}).get("actions") or []):
        action_name = str(action.get("name") or "")
        for si, step in enumerate(action.get("steps") or []):
            if step.get("kind") != "http_request":
                continue
            args = step.get("args") or {}
            method = str(args.get("method") or "GET").upper()
            path = str(args.get("path") or "")
            if (method == "POST" and not str(args.get("body") or "").strip()
                    and (_LOGIN_PATH_RE.search(path)
                         or _LOGIN_PATH_RE.search(action_name))):
                return ai, si, action, step
    return None


def login_request_issue(adapter: dict, staged: dict) -> str | None:
    """Flag an empty login POST that ignores an observed submit request."""
    hints = _staged_login_hints(staged)
    if not hints:
        return None
    observed = next((hint for hint in hints if hint.get("endpoint")), None)
    if not observed:
        return None
    located = _find_empty_login_post(adapter)
    if not located:
        return None
    _, _, _, step = located
    args = step.get("args") or {}
    fields = ", ".join(str(item.get("name") or "?")
                       for item in observed.get("fields") or []) or "(none observed)"
    return (
        f"empty POST {args.get('path')} ignores observed login submission "
        f"{str(observed.get('method') or 'POST').upper()} "
        f"{observed.get('endpoint')} with fields {fields}"
    )


def apply_login_request_fallback(adapter: dict, result: dict,
                                 staged: dict) -> tuple[dict, dict]:
    """Replace an empty login POST with observed JS login or Basic defaults.

    The replacement is only a candidate: AdapterExecutor still has to execute
    it and pass the evaluator-owned acceptance checks.
    """
    hints = _staged_login_hints(staged)
    if not hints:
        return adapter, {"applied": 0, "reason": "no login request hints"}
    located = _find_empty_login_post(adapter)
    if not located:
        return adapter, {"applied": 0, "reason": "no empty login POST"}
    ai, si, action, old_step = located
    old_args = old_step.get("args") or {}
    host = str(old_args.get("host") or "127.0.0.1")
    port = int(old_args.get("port") or 80)
    actions = copy.deepcopy((adapter or {}).get("actions") or [])
    steps = actions[ai].setdefault("steps", [])

    for hint in hints:
        endpoint = str(hint.get("endpoint") or "")
        if not endpoint:
            continue
        body = login_hints.build_login_body(hint)
        method = str(hint.get("method") or "POST").upper()
        if body and method == "POST":
            headers = {str(k): str(v) for k, v in
                       (old_args.get("headers") or {}).items()}
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            new_args = {
                "method": "POST", "path": endpoint, "port": port,
                "host": host, "headers": headers, "body": body,
                "auth": None,
            }
            new_step = copy.deepcopy(old_step)
            new_step["args"] = new_args
            steps[si] = new_step
            has_followup = any(
                step.get("kind") == "http_request"
                and str((step.get("args") or {}).get("path") or "") == "/"
                for step in steps[si + 1:])
            if not has_followup:
                steps.insert(si + 1, {"kind": "http_request", "args": {
                    "method": "GET", "path": "/", "port": port, "host": host,
                    "headers": {}, "body": "", "auth": None,
                }})
            new_adapter = dict(adapter or {})
            new_adapter["actions"] = actions
            return new_adapter, {
                "applied": 1, "strategy": "js_request",
                "endpoint": endpoint, "method": "POST",
                "fields": [item.get("name") for item in hint.get("fields") or []],
                "source": hint.get("path"),
                "replaced_path": str(old_args.get("path") or ""),
                "followup": "GET /",
                "note": "page defaults/transforms used as a candidate; acceptance decides",
            }

    for hint in hints:
        credentials = hint.get("credentials") or {}
        username = str(credentials.get("username") or "")
        if not username or "password" not in credentials:
            continue
        new_step = copy.deepcopy(old_step)
        new_step["args"] = {
            "method": "GET", "path": "/", "port": port, "host": host,
            "headers": {}, "body": "",
            "auth": {"type": "basic", "username": username,
                     "password": str(credentials.get("password") or "")},
        }
        steps[si] = new_step
        new_adapter = dict(adapter or {})
        new_adapter["actions"] = actions
        return new_adapter, {
            "applied": 1, "strategy": "basic_auth",
            "endpoint": "/", "method": "GET",
            "replaced_path": str(old_args.get("path") or ""),
            "source": hint.get("path"),
            "note": "page hidden-input defaults used as a candidate; acceptance decides",
        }
    return adapter, {"applied": 0, "reason": "hints have no buildable fields or credentials"}


def _wait_port_failed(result) -> bool:
    for entry in (result or {}).get("history") or []:
        step = entry.get("step") or {}
        if (step.get("kind") == "wait_port"
                and (entry.get("result") or {}).get("ok") is False):
            return True
    signature = failure_signature(result or {})
    return "port timed out" in signature or "wait_port" in signature


def apply_httpd_start_args_fallback(adapter, rootfs, result):
    """Deterministically add ``-h <www> -p <port>`` to a bare httpd launch.

    Some D-Link-style daemons do not listen when started as a bare
    ``/sbin/httpd``.  The existing dynamic ServiceSession already knows the
    generic WWW-dir heuristic; reuse it during adapter repair, but only for a
    bare ``httpd`` argv after an observed wait_port timeout.
    """
    if not _wait_port_failed(result) or not rootfs:
        return adapter, {"applied": 0, "reason": "no wait_port failure"}
    service_starts = [
        step for action in (adapter or {}).get("actions") or []
        for step in action.get("steps") or []
        if step.get("kind") in ("start_process", "chroot_exec")]
    httpd_aliases = {"httpd", "httpds"}
    if any(os.path.basename(str((step.get("args") or {}).get(
            "argv", [""])[0])).lower() not in httpd_aliases
           for step in service_starts):
        return adapter, {
            "applied": 0,
            "reason": "another service entry is already being started",
        }
    try:
        from mango.dynamic.dynamic_runner import _guess_server_args
    except Exception:                                       # noqa: BLE001
        return adapter, {"applied": 0, "reason": "server args helper unavailable"}
    port = None
    for action in (adapter or {}).get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") == "wait_port":
                port = (step.get("args") or {}).get("port")
                break
        if port is not None:
            break
    port = port or 80
    updated = copy.deepcopy(adapter or {})
    changes = []
    for action in updated.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") != "start_process":
                continue
            args = step.get("args") or {}
            argv = list(args.get("argv") or [])
            if (len(argv) != 1
                    or os.path.basename(str(argv[0])).lower() != "httpd"):
                continue
            extra = _guess_server_args(str(argv[0]), str(rootfs))
            if not extra:
                continue
            extra = [str(port) if item == "{port}" else item for item in extra]
            args["argv"] = argv + extra
            step["args"] = args
            changes.append({"action": action.get("name"),
                            "argv": args["argv"]})
    if not changes:
        return adapter, {"applied": 0,
                         "reason": "no bare httpd start_process with www dir"}
    return updated, {"applied": len(changes),
                     "strategy": "httpd_start_args",
                     "changes": changes}


def adapter_fingerprint(adapter: dict) -> str:
    """Stable fingerprint excluding the evaluator-owned acceptance field."""
    body = {k: v for k, v in (adapter or {}).items()
            if k not in ("acceptance", "other")}
    return hashlib.sha256(json.dumps(
        body, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def summarize_adapter_change(previous: dict, current: dict) -> dict:
    """Record whether a repair changed one targeted point or many."""
    fields = sorted(k for k in set(previous) | set(current)
                    if k not in ("acceptance", "other")
                    and previous.get(k) != current.get(k))
    changed_actions = []
    if "actions" in fields:
        def named(value):
            return {str(a.get("name") or f"#{i}"): json.dumps(
                a, ensure_ascii=False, sort_keys=True)
                    for i, a in enumerate(value.get("actions") or [])
                    if isinstance(a, dict)}
        old, new = named(previous), named(current)
        changed_actions = sorted(k for k in set(old) | set(new)
                                 if old.get(k) != new.get(k))
    return {
        "changed_fields": fields,
        "changed_actions": changed_actions,
        "single_point": fields == ["actions"] and len(changed_actions) == 1,
    }


_REPAIR_STEP_GROUPS = {
    "service-start": {"start_process", "chroot_exec"},
    "readiness": {"wait_port", "wait_path"},
    "http-request": {"http_request"},
}


def repair_regression_issue(result: dict, candidate: dict) -> str | None:
    """Reject repairs that drop successful core startup/readiness steps."""
    successful = set()
    for entry in (result or {}).get("history") or []:
        step = entry.get("step") or {}
        outcome = entry.get("result") or {}
        if outcome.get("ok") is True and step.get("kind"):
            successful.add(step.get("kind"))
    candidate_kinds = {
        step.get("kind")
        for action in (candidate or {}).get("actions") or []
        for step in action.get("steps") or []
    }
    missing = []
    for label, kinds in _REPAIR_STEP_GROUPS.items():
        if successful & kinds and not candidate_kinds & kinds:
            missing.append(label)
    if not missing:
        return None
    return (
        "repair dropped successful core step group(s): "
        + ", ".join(missing)
        + "; keep working startup/readiness/request steps while changing "
        "only the failing point"
    )


def build_repair_messages(staged: dict, adapter: dict, result: dict, *,
                          previous_repairs: list[dict] | None = None,
                          signature_repeated: bool = False,
                          knowledge_stats: dict | None = None,
                          rootfs=None, runtime_probe: dict | None = None,
                          init_runtime: dict | None = None) -> list[dict]:
    """Build compact repair context from evidence + last execution failure."""
    failed = {
        "status": result.get("status"),
        "failed_action": result.get("failed_action"),
        "warnings": result.get("warnings"),
        "acceptance": result.get("acceptance"),
        "tail": result.get("history", [])[-5:],
        "process_tails": result.get("process_tails"),
        "blockers": extract_runtime_blockers(result),
    }
    system = SYSTEM_PROMPT + (
        "\\nREPAIR MODE: You already produced an adapter; the executor ran it and "
        "returned the failure below. Output a complete corrected adapter JSON. "
        "The adapter MUST include an `acceptance` list of formal checks, e.g. "
        '{"kind":"http_body_contains","text":"index.asp"} or '
        '{"kind":"file_exists","path":"/tmp/..."}. '
        "Keep every allowed step kind rule from above and do not regress working steps."
        " The evaluator's acceptance conditions are FIXED and will overwrite yours;"
        " changing or weakening acceptance cannot succeed. If acceptance failed,"
        " fix the actual behavior. Treat credential_hints as firmware ground "
        "truth; an empty credential value means the password is empty. If "
        "credential_hints['admin_password'] == '', the HTTP form must use "
        "login_pass= and log_pass= (base64 of an empty string is empty) — never "
        "the literal password 'admin'.\n"
        "LOGIN FORM: if login_form_hints is present, use its observed form "
        "action/method, field names, hidden fields and base64_fields; do not "
        "replace page-declared encodings with plaintext credentials.\n"
        "LOGIN REQUEST: if login_request_hints is present, use the observed "
        "submit endpoint/method/fields and apply their transforms (for example "
        "md5) to page-declared default values. A POST to a login page with an "
        "empty body is not an observed login submission when a different "
        "endpoint is listed. Treat page-default credentials as candidates, "
        "not guaranteed success; formal acceptance still decides.\n"
        "REPAIR DISCIPLINE: propose exactly ONE targeted modification per iteration; "
        "do not bundle unrelated fixes. If the failure signature was already tried, "
        "do not repeat the same change.\n"
        "STARTUP PLAN: if startup_plan is present, use its minimal_startup_script "
        "as an ordered service-critical candidate plan; suppression_manifest "
        "lists hardware lines temporarily hidden and may be restored when "
        "needed. The plan is heuristic and never overrides acceptance.\n"
        "SUPPORT PROFILE: if support_profile is present, its service host/port/"
        "bootstrap/arch and dynamic_defaults are SHA-verified firmware facts; "
        "use them in the adapter.\n"
        "GREENHOUSE-DERIVED ROADBLOCK -> INTERVENTION DIGEST "
        "(roadblock|mode|step_kinds|support):\n" + prompt_digest(include_gaps=False)
        + "\nRUNTIME PROBE: if runtime_probe is present, it is a deterministic "
        "candidate list derived from rootfs/init/daemon evidence and the last "
        "failure. Treat its steps as unverified candidates, not ground truth; "
        "use only the smallest step that addresses the reported blockers and "
        "never let it override acceptance. If runtime_probe."
        "missing_critical_steps is present, incorporate those exact structural "
        "steps (host/interface, dependency startup, device files, binary "
        "patch, wait_port/wait_path) unless you have concrete contrary "
        "evidence; do not silently replace the probe host with loopback.\n"
        "INIT RUNTIME: if init_runtime is present, it is a bounded real execution "
        "of the firmware's own init chain with per-step process/listener/mount "
        "snapshots. Use its started/exited processes, current listeners, blockers "
        "and warnings as evidence. A snapshot without a target listener is a "
        "runtime observation, not a vulnerability verdict; do not claim the "
        "service is up without a listener and acceptance evidence. The probe "
        "uses a temporary snapshot and is restored after the probe, so its PIDs "
        "and listeners describe the probe, not a still-running service. When "
        "init_runtime.wait is present, use its conditions, polls, elapsed and "
        "satisfied fields; satisfied=false only means the target did not appear "
        "in that probe window, not a firmware safety or failure verdict. Use "
        "init_runtime.blockers (kind/resource/layer/tier_hint/roadblock) and "
        "intervention_candidates. A kernel_or_driver blocker with tier B is a "
        "runtime boundary, not a user-space adapter bug; do not pretend to fix "
        "it with an invented adapter step. user_space candidates may guide one "
        "targeted repair.\n"
        "LIVE SERVICE SIGNAL: when wait_port succeeded but http_request failed "
        "with RemoteDisconnected/ConnectionReset and process_tails show the "
        "server exited with a signal (negative returncode), the request itself "
        "triggered the server exit. Keep the working startup steps and change "
        "the request surface instead of adding more runtime directories/files: "
        "try a different observed or conventional bootstrap/login route and "
        "only the authentication form that route advertises. If the server "
        "stays alive after a request but returns a rejection status, fix the "
        "request/auth rather than the startup environment.\n"
    )
    context = staged.get("structured_context") or {}
    diagnosis = diagnose_fault(result)
    user = {
        "facts": staged.get("facts", {}),
        "briefing": _briefing_compact(staged),
        "previous_adapter": adapter,
        "execution_result": failed,
        "failure_signature": failure_signature(result),
        "previous_repairs": (previous_repairs or [])[-5:],
        "signature_repeated": signature_repeated,
        "diagnosis": diagnosis,
        "signature_knowledge": knowledge_stats or {},
    }
    plan = context.get("minimal_startup_plan")
    if plan:
        user["startup_plan"] = {
            **plan,
            "minimal_startup_script": plan.get("script"),
            "service_critical": context.get("service_critical") or [],
        }
    if staged.get("support_profile"):
        user["support_profile"] = staged["support_profile"]
    if runtime_probe is None and rootfs:
        runtime_probe = runtime_probe_for_failure(rootfs, staged, result)
    if runtime_probe:
        if ("probe_steps" in runtime_probe
                and "missing_critical_steps" not in runtime_probe):
            runtime_probe = dict(runtime_probe)
            runtime_probe["missing_critical_steps"] = probe_adoption_gaps(
                runtime_probe.get("probe_steps") or [], adapter)
        user["runtime_probe"] = runtime_probe
    if init_runtime:
        user["init_runtime"] = init_runtime
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(user, ensure_ascii=False)},
    ]


class AutoRepairLoop:
    def __init__(self, rootfs, staged: dict, initial_adapter: dict, chat, *,
                 max_rounds=2, max_tokens=3000, log=None, attempt_fn=None,
                 acceptance=None, knowledge_path=None, probe_rootfs=None,
                 init_runtime_probe=False, init_probe_fn=None,
                 init_probe_timeout=8.0, init_probe_settle=2.0,
                 init_probe_max_commands=8, init_probe_wait_timeout=20.0,
                 service_binaries=None):
        self.rootfs = Path(rootfs).resolve()
        self.probe_rootfs = (Path(probe_rootfs).resolve()
                             if probe_rootfs else self.rootfs)
        self.staged = staged
        self.adapter = initial_adapter
        self.chat = chat
        self.max_rounds = max_rounds
        self.max_tokens = max_tokens
        self.log = log or (lambda *a, **k: None)
        self.attempt_fn = attempt_fn
        self.acceptance = (
            copy.deepcopy(acceptance) if acceptance is not None
            else copy.deepcopy((initial_adapter or {}).get("acceptance"))
        )
        self.knowledge = (RepairKnowledge(knowledge_path)
                          if knowledge_path else None)
        self.trace: list[dict] = []
        self.init_runtime_probe = bool(init_runtime_probe)
        self.init_probe_fn = init_probe_fn
        self.init_probe_timeout = init_probe_timeout
        self.init_probe_settle = init_probe_settle
        self.init_probe_max_commands = init_probe_max_commands
        self.init_probe_wait_timeout = init_probe_wait_timeout
        self._init_probe_done = False
        self._init_probe_cache = None
        self._init_intervention_applied = False
        self._runtime_asset_intervention_applied = False
        self.service_binaries = [
            str(path) for path in (service_binaries or []) if path]

    @staticmethod
    def _init_wait_conditions(adapter: dict,
                              service_binaries=None) -> list[dict]:
        """Use the adapter's own readiness target as the init-probe wait."""
        actions = (adapter or {}).get("actions") or []
        expected = [str(path) for path in (service_binaries or []) if path]
        for action in actions:
            for step in action.get("steps") or []:
                if step.get("kind") != "start_process":
                    continue
                argv = (step.get("args") or {}).get("argv") or []
                if argv and str(argv[0]).startswith("/"):
                    expected.append(str(argv[0]))
        for kind in ("wait_port", "wait_path", "http_request"):
            for action in actions:
                for step in action.get("steps") or []:
                    if step.get("kind") != kind:
                        continue
                    args = step.get("args") or {}
                    if kind == "wait_path":
                        path = args.get("path")
                        if path:
                            return [{"kind": "path", "path": str(path)}]
                    else:
                        try:
                            port = int(args.get("port") or 80)
                        except (TypeError, ValueError):
                            port = 80
                        condition = {
                            "kind": "port", "port": port,
                            "host": str(args.get("host") or ""),
                        }
                        if expected:
                            condition["expected_binaries"] = sorted(set(expected))
                        return [condition]
        return []

    def _run_init_probe(self, wait_for=None):
        """Run one init-chain probe, with filesystem/process cleanup."""
        if not self.init_runtime_probe or self._init_probe_done:
            return None
        self._init_probe_done = True
        try:
            if self.init_probe_fn is not None:
                raw = self.init_probe_fn(
                    wait_for=wait_for,
                    wait_timeout=self.init_probe_wait_timeout)
            else:
                raw = run_with_snapshot(
                    self.rootfs, timeout=self.init_probe_timeout,
                    settle=self.init_probe_settle,
                    max_commands=self.init_probe_max_commands,
                    wait_for=wait_for,
                    wait_timeout=self.init_probe_wait_timeout,
                    log=self.log)
            return compact_init_runtime(raw)
        except Exception as exc:                       # noqa: BLE001
            return compact_init_runtime({
                "schema": "mango-init-runtime/1", "status": "error",
                "steps": [],
                "error": f"{type(exc).__name__}: {exc}",
            })

    def _attempt(self, adapter: dict) -> dict:
        if self.attempt_fn is not None:
            return self.attempt_fn(adapter)
        exe = AdapterExecutor(self.rootfs)
        warnings = exe.preflight(adapter)
        if warnings:
            return {"status": "preflight_failed", "warnings": warnings,
                    "history": []}
        snap = DirectorySnapshot(self.rootfs)
        shm_before = sysv_shm_ids()
        snap.create()
        try:
            result = exe.run(adapter)
            result = exe.finalize_acceptance(adapter, result)
        except BaseException:
            exe.terminate_children()
            exe.cleanup_interfaces()
            cleanup_new_sysv_shm(shm_before)
            snap.restore()
            raise
        if result.get("status") not in ("accepted", "executed"):
            exe.terminate_children()
            exe.cleanup_interfaces()
            result["process_tails"] = exe.process_tails()
            result["cleaned_shm"] = cleanup_new_sysv_shm(shm_before)
            snap.restore()
            result["rolled_back"] = True
        elif result.get("status") == "executed":
            # Formal acceptance is required to call an adapter accepted.
            result["status"] = "acceptance_missing"
            exe.terminate_children()
            exe.cleanup_interfaces()
            result["cleaned_shm"] = cleanup_new_sysv_shm(shm_before)
            snap.restore()
            result["rolled_back"] = True
        return result

    def run(self) -> dict:
        started = time.time()
        self.trace = []
        self.repair_history = []
        self._init_probe_cache = None
        self._init_intervention_applied = False
        seen_signatures = set()
        seen_adapters = set()
        last_signature = None
        adapter = self.adapter
        for round_no in range(1, self.max_rounds + 1):
            if self.acceptance is not None:
                adapter = dict(adapter)
                adapter["acceptance"] = copy.deepcopy(self.acceptance)
            fingerprint = adapter_fingerprint(adapter)
            if fingerprint in seen_adapters:
                self.trace.append({"round": round_no, "adapter": adapter,
                                   "duplicate_adapter": True})
                self.repair_history.append({"round": round_no,
                                             "duplicate_adapter": True})
                self.log("[repair-loop] duplicate adapter; stopping")
                return {"status": "duplicate_adapter", "rounds": round_no,
                        "elapsed_s": round(time.time() - started, 1),
                        "adapter": adapter, "trace": self.trace,
                        "repair_history": self.repair_history}
            seen_adapters.add(fingerprint)
            self.log(f"[repair-loop] attempt {round_no}: {adapter.get('name')}")
            login_issue = login_request_issue(adapter, self.staged)
            if login_issue:
                located = _find_empty_login_post(adapter) or (0, 0, {}, {})
                self.log(f"[repair-loop] login guard: {login_issue}")
                result = {
                    "status": "preflight_failed",
                    "warnings": [login_issue],
                    "failed_action": located[2].get("name"),
                    "history": [],
                }
            else:
                result = self._attempt(adapter)
            if result.get("status") == "accepted":
                self.trace.append({"round": round_no, "adapter": adapter,
                                   "result": result})
                if self.knowledge and last_signature:
                    self.knowledge.record_success(last_signature,
                                                  adapter.get("name"))
                    self.knowledge.save()
                return {"status": "accepted", "rounds": round_no,
                        "elapsed_s": round(time.time() - started, 1),
                        "adapter": adapter, "trace": self.trace,
                        "repair_history": self.repair_history}
            signature = failure_signature(result)
            repeated = signature in seen_signatures
            seen_signatures.add(signature)
            probe = runtime_probe_for_failure(
                self.probe_rootfs, self.staged, result)
            if probe:
                probe = dict(probe)
                probe["missing_critical_steps"] = probe_adoption_gaps(
                    probe.get("probe_steps") or [], adapter)
            init_probe = None
            if round_no < self.max_rounds:
                init_probe = self._run_init_probe(
                    wait_for=self._init_wait_conditions(
                        adapter, self.service_binaries))
                if init_probe:
                    self._init_probe_cache = init_probe
            trace_entry = {"round": round_no, "adapter": adapter,
                           "result": result,
                           "failure_signature": signature,
                           "repeated_signature": repeated}
            if probe:
                trace_entry["runtime_probe"] = probe
            if init_probe:
                trace_entry["init_runtime"] = init_probe
            self.trace.append(trace_entry)
            history_entry = {
                "round": round_no, "failure_signature": signature,
                "failed_action": result.get("failed_action"),
                "status": result.get("status"), "repeated": repeated}
            if probe:
                history_entry["runtime_probe"] = {
                    "id": probe.get("id"),
                    "fault_types": probe["trigger"]["fault_types"],
                    "step_count": len(probe.get("probe_steps") or []),
                    "missing_critical": len(
                        probe.get("missing_critical_steps") or []),
                    "evidence": probe.get("evidence", [])[:5],
                }
            if init_probe:
                history_entry["init_runtime"] = {
                    "status": init_probe.get("status"),
                    "mode": init_probe.get("mode"),
                    "started_steps": init_probe.get("started_steps"),
                    "failed_steps": init_probe.get("failed_steps"),
                    "listeners": len(init_probe.get("listeners") or []),
                    "blockers": len(init_probe.get("blockers") or []),
                }
            self.repair_history.append(history_entry)
            knowledge_stats = None
            if self.knowledge:
                knowledge_stats = self.knowledge.lookup(signature) or {}
                self.knowledge.record_attempt(signature, adapter.get("name"))
                self.knowledge.save()
            last_signature = signature
            if (probe and not self._runtime_asset_intervention_applied
                    and round_no < self.max_rounds):
                fallback, asset_meta = apply_runtime_asset_steps(adapter, probe)
                if asset_meta.get("applied") and asset_meta.get("asset_copies"):
                    self._runtime_asset_intervention_applied = True
                    intervention = {
                        **asset_meta,
                        "source": "runtime_probe.host_assets",
                        "note": ("deterministic runtime asset/env intervention "
                                 "attempted before LLM repair"),
                    }
                    self.repair_history[-1]["runtime_asset_intervention"] = \
                        intervention
                    self.trace[-1]["runtime_asset_intervention"] = intervention
                    self.log("[repair-loop] deterministic runtime assets: "
                             + json.dumps({
                                 "asset_copies": asset_meta.get("asset_copies"),
                                 "env_updates": asset_meta.get("env_updates"),
                             }, ensure_ascii=False))
                    adapter = fallback
                    continue
            if (init_probe and not self._init_intervention_applied
                    and round_no + 1 < self.max_rounds):
                steps = deterministic_init_steps(
                    init_probe.get("blockers") or [], adapter,
                    rootfs=self.rootfs, limit=4)
                if steps:
                    fallback, meta = apply_probe_critical_steps(adapter, steps)
                    if meta.get("applied"):
                        self._init_intervention_applied = True
                        intervention = {
                            **meta,
                            "source": "init_runtime.blockers",
                            "steps": steps,
                            "note": ("deterministic device/dependency replay "
                                     "attempted before the next LLM repair"),
                        }
                        self.log(
                            "[repair-loop] deterministic init intervention: "
                            + json.dumps(steps, ensure_ascii=False))
                        self.repair_history[-1]["init_intervention"] = intervention
                        self.trace[-1]["init_intervention"] = intervention
                        adapter = fallback
                        continue
            if round_no >= self.max_rounds:
                break
            messages = build_repair_messages(
                self.staged, adapter, result,
                previous_repairs=self.repair_history,
                signature_repeated=repeated,
                knowledge_stats=knowledge_stats,
                rootfs=str(self.probe_rootfs),
                runtime_probe=probe,
                init_runtime=init_probe or self._init_probe_cache)
            repaired = None
            last_error = ""
            response_errors = []
            for response_attempt in range(1, 4):
                try:
                    reply = self.chat(
                        None, messages, max_tokens=self.max_tokens)
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    response_errors.append({
                        "attempt": response_attempt,
                        "stage": "chat",
                        "error": last_error,
                    })
                    self.log(
                        f"[repair-loop] repair response {response_attempt} "
                        f"failed: {last_error}")
                    continue
                try:
                    candidate = extract_json_object(reply)
                    candidate = validate_adapter(candidate)
                    regression = repair_regression_issue(result, candidate)
                    if regression:
                        raise RuntimeAgentError(regression)
                    repaired = candidate
                    break
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    response_errors.append({
                        "attempt": response_attempt,
                        "stage": "validation",
                        "error": last_error,
                    })
                    self.log(
                        f"[repair-loop] repair response {response_attempt} "
                        f"rejected: {last_error}")
                    messages = [
                        *messages,
                        {"role": "assistant", "content": reply},
                        {"role": "user", "content": (
                            "That adapter response was rejected: "
                            f"{last_error}. Return a complete corrected "
                            "adapter JSON object with the required top-level "
                            "fields (name, goal, probe, actions); do not omit "
                            "or abbreviate previously working fields.")},
                    ]
            if response_errors:
                self.repair_history[-1]["repair_response_errors"] = \
                    response_errors
            if repaired is None:
                self.trace.append({
                    "round": round_no,
                    "repair_error": last_error,
                    "repair_response_errors": response_errors,
                })
                return {
                    "status": "repair_error",
                    "rounds": round_no,
                    "elapsed_s": round(time.time() - started, 1),
                    "error": last_error,
                    "adapter": adapter,
                    "trace": self.trace,
                    "repair_history": self.repair_history,
                }
            change = summarize_adapter_change(adapter, repaired)
            self.repair_history[-1]["repair_change"] = change
            self.trace[-1]["repair_change"] = change
            if not change["single_point"]:
                self.log("[repair-loop] multi-point repair: " +
                         ", ".join(change["changed_fields"]))
            if (adapter_fingerprint(repaired) == fingerprint
                    and probe and probe.get("missing_critical_steps")):
                fallback, fallback_meta = apply_probe_critical_steps(
                    repaired, probe["missing_critical_steps"])
                if adapter_fingerprint(fallback) != fingerprint:
                    self.log(
                        "[repair-loop] model returned no change; applying "
                        f"{fallback_meta.get('applied', 0)} deterministic probe "
                        "critical steps")
                    self.repair_history[-1]["probe_fallback"] = fallback_meta
                    self.trace[-1]["probe_fallback"] = fallback_meta
                    repaired = fallback
            if (adapter_fingerprint(repaired) == fingerprint
                    and result.get("status") == "acceptance_failed"):
                fallback, fallback_meta = apply_acceptance_redirect_fallback(
                    repaired, result)
                if adapter_fingerprint(fallback) != fingerprint:
                    self.log(
                        "[repair-loop] model returned no change; following "
                        f"observed JS login redirect {fallback_meta.get('path')}")
                    self.repair_history[-1]["redirect_fallback"] = fallback_meta
                    self.trace[-1]["redirect_fallback"] = fallback_meta
                    repaired = fallback
            if adapter_fingerprint(repaired) == fingerprint:
                fallback, fallback_meta = apply_login_request_fallback(
                    repaired, result, self.staged)
                if adapter_fingerprint(fallback) != fingerprint:
                    self.log(
                        "[repair-loop] model returned no change; applying "
                        "deterministic login fallback: "
                        f"{fallback_meta.get('strategy')} "
                        f"{fallback_meta.get('endpoint')}")
                    self.repair_history[-1]["login_fallback"] = fallback_meta
                    self.trace[-1]["login_fallback"] = fallback_meta
                    repaired = fallback
            fallback, fallback_meta = apply_httpd_start_args_fallback(
                repaired, self.probe_rootfs, result)
            if fallback_meta.get("applied"):
                self.log("[repair-loop] deterministic httpd start args: "
                         + json.dumps(fallback_meta.get("changes") or [],
                                      ensure_ascii=False))
                self.repair_history[-1]["httpd_args_fallback"] = fallback_meta
                self.trace[-1]["httpd_args_fallback"] = fallback_meta
                repaired = fallback
            adapter = repaired
        return {"status": "budget_exhausted", "rounds": len(self.trace),
                "elapsed_s": round(time.time() - started, 1),
                "adapter": adapter, "trace": self.trace,
                "repair_history": self.repair_history}

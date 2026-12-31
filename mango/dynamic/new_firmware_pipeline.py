"""One-command product entry for the new-firmware automatic loop.

The pipeline stitches the existing components together:

    StagedDiscoveryAgent -> AdapterComposer -> AutoRepairLoop
        -> accepted adapter -> new_firmware_runner (auto_loop/auto_endpoint)

It writes discovery/staged/proposed-adapter/repair/accepted-adapter/result
artifacts into ``--outdir``.  No truth is accepted by this entry; the final
verdict is a discovery verdict and never a recall claim.

Local mode (the rootfs is on this machine):

    sudo python3 -m mango.dynamic.new_firmware_pipeline \
        --rootfs /path/rootfs --reports /path/reports \
        --binary /path/rootfs/usr/bin/httpd \
        --config config.hybrid-deepseek.json \
        --acceptance-file acceptance.json --outdir runs/article

SSH mode (discovery/LLM run on the Windows host; firmware execution on a
Linux VM).  --rootfs is the rootfs path readable on this host for Stage1;
--remote-rootfs, --reports and --binary are paths on the VM:

    python -m mango.dynamic.new_firmware_pipeline \
        --rootfs D:/fw/rootfs --remote-rootfs /home/u/fw/rootfs \
        --reports /home/u/fw/reports --binary /home/u/fw/rootfs/usr/bin/httpd \
        --config config.hybrid-deepseek.json \
        --acceptance-file acceptance.json --hints-file hints.json \
        --ssh-target u@192.168.56.101 --remote-repo /home/u/mango-agent \
        --outdir runs/article

The CLI needs an acceptance-check list because the current StagedDiscovery /
AdapterComposer artifacts do not carry one.  Environment hints are optional
but can substantially shorten the repair loop.
"""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import posixpath
import re
import shlex
import subprocess
import time
from pathlib import Path

from mango.dynamic import run_conditions
from mango.dynamic import rootfs_preflight
from mango.dynamic import new_firmware_runner as runner

_DEFAULT_EVIDENCE_DIR = Path(__file__).resolve().parents[2] / "docs" / "evidence"
_GENERIC_HINT_TOKENS = {
    "rootfs", "root", "cross", "fw", "firmware", "chatgpt", "mango",
    "agent", "dlink", "tenda", "asus", "linksys", "edimax", "netgear",
}


def derive_acceptance(adapter):
    """Derive a deterministic acceptance check from a proposed adapter.

    A proposed adapter that reaches an HTTP request must have its **last**
    request return HTTP 200.  When the sequence first fetches a login/auth
    page and then continues, the last response must not still contain that
    login page path (a 200 login-page redirect is not authentication).
    Composer artifacts do not normally carry acceptance; an explicit
    --acceptance-file still overrides this rule.
    """
    http_requests = []
    for action in adapter.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") == "http_request":
                http_requests.append((action, step.get("args") or {}))
    if not http_requests:
        return None
    acceptance = [{"kind": "http_last_status", "status": 200}]
    last_args = http_requests[-1][1]
    last_headers = {str(key).lower(): str(value)
                    for key, value in (last_args.get("headers") or {}).items()}
    if "checkadminpassword3" in last_headers.get("x-jnap-action", "").lower():
        # A static file or wrong CGI mapping can still return HTTP 200 (for
        # example the ELF binary at /JNAP/index.cgi).  Require the JNAP
        # response shape instead of accepting a bare 200.
        acceptance.append({"kind": "http_body_contains",
                           "text": "isPasswordValid"})
    if len(http_requests) > 1:
        first_action, first_args = http_requests[0]
        first_path = str(first_args.get("path") or "")
        action_name = str(first_action.get("name") or "").lower()
        path_low = first_path.lower()
        auth_like = any(token in path_low
                        for token in ("login", "logon", "signin", "auth"))
        auth_like = auth_like or any(token in action_name
                                     for token in ("login", "logon", "signin"))
        marker = first_path.lstrip("/")
        if auth_like and marker:
            acceptance.append({"kind": "http_last_body_not_contains",
                               "text": marker})
    return acceptance


def _accepted_adapter_candidates(evidence_dir):
    root = Path(evidence_dir)
    if not root.is_dir():
        return
    for path in root.rglob("*.json"):
        name = path.name.lower()
        if not any(tag in name for tag in ("accepted", "solved")):
            continue
        try:
            value = json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
        if (isinstance(value, dict) and value.get("actions")
                and value.get("acceptance")):
            yield path, value


def _rootfs_aliases(rootfs):
    text = Path(rootfs).parent.name.lower()
    tokens = set(re.findall(r"[a-z0-9]+", text))
    return {t for t in tokens if len(t) >= 2 and t not in _GENERIC_HINT_TOKENS}


def auto_hints(rootfs, evidence_dir=None):
    """Find an evidence-backed prior accepted adapter and derive hints.

    Selection uses the owning directory name (e.g. dlink-m32 -> "m32") so a
    known firmware gets its previously verified environment facts without a
    manual JSON file.  A firmware with no matching accepted evidence yields
    no hints (a true blind run); explicit --hints-file always overrides.
    """
    aliases = _rootfs_aliases(rootfs)
    if not aliases:
        return [], None
    best = None
    for path, adapter in _accepted_adapter_candidates(
            evidence_dir or _DEFAULT_EVIDENCE_DIR):
        low = str(path).lower()
        matches = sum(1 for token in aliases if token in low)
        if not matches:
            continue
        score = (matches, path.stat().st_mtime)
        if best is None or score > best[0]:
            best = (score, path, adapter)
    if best is None:
        return [], None
    _, path, adapter = best
    hints = [
        "Verified prior accepted adapter evidence for this same known firmware "
        "(auto-selected from the repository). The action sequence below "
        "actually passed acceptance; use its concrete paths, arguments and "
        "order as a known-good template to repair the fresh composer "
        "proposal above."
    ]
    for action in adapter.get("actions") or []:
        steps = []
        for step in action.get("steps") or []:
            kind = step.get("kind")
            args = step.get("args") or {}
            steps.append(f"{kind} {json.dumps(args, ensure_ascii=False)}")
        hints.append(f"Prior accepted action {action.get('name')}: " +
                     " ; ".join(steps))
    return hints, str(path)


def _write_json(path, value) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


def _read_optional_list(path, what):
    if not path:
        return None
    value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(value, list):
        raise ValueError(f"{what} must be a JSON array")
    return value


def _load_api_key(config):
    env_name = config.get("api_key_env")
    if not env_name or os.environ.get(env_name):
        return
    try:
        from mango.core.credentials import load_key
        key = load_key(env_name)
    except Exception:
        key = ""
    if key:
        os.environ[env_name] = key


def _make_chat(config, ledger_path, max_calls, max_total_tokens):
    if importlib.util.find_spec("agent") is not None:
        from mango.dynamic.online_client import OnlineChatClient
        client = OnlineChatClient(
            config, max_calls=max_calls, max_total_tokens=max_total_tokens,
            timeout_seconds=int(config.get("timeout_seconds") or 240),
            ledger_path=str(ledger_path))

        class _ChatAdapter:
            """Accept chat(messages) and chat(config, messages) callers."""

            def __call__(self, *args, **kwargs):
                if len(args) >= 2 and isinstance(args[0], dict):
                    config_arg, messages = args[0], args[1]
                    return client(config_arg, messages, **kwargs)
                if not args:
                    raise TypeError("chat requires messages")
                return client(client.config, args[0], **kwargs)

            def __getattr__(self, name):
                return getattr(client, name)

        return _ChatAdapter()
    # Same-process/VM mode can run without the desktop agent module.
    from mango.dynamic.runtime_agent import chat_completion

    class _Chat:
        def __call__(self, _config, messages, *, max_tokens=None, **_kw):
            return chat_completion(config, messages, max_tokens=max_tokens)

    return _Chat()


def _budget_summary(chat):
    if hasattr(chat, "usage_summary"):
        try:
            usage = chat.usage_summary()
            return {k: usage.get(k) for k in ("calls", "total_tokens")}
        except Exception:
            pass
    return {}


def _adapter_interface_names(adapter):
    names = set()
    for action in adapter.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") == "ensure_dummy_interface":
                name = (step.get("args") or {}).get("name")
                if name:
                    names.add(str(name))
    return sorted(names)


def _adapter_wait_paths(adapter):
    paths = set()
    for action in adapter.get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") == "wait_path":
                path = (step.get("args") or {}).get("path")
                if path:
                    paths.add(str(path))
    return sorted(paths)


def _acceptance_or_error(acceptance, adapter):
    chosen = acceptance or adapter.get("acceptance")
    if not chosen:
        return None
    if not isinstance(chosen, list):
        raise ValueError("acceptance must be a JSON array")
    return chosen


def runtime_assistance(adapter) -> dict:
    """Return auditable host-asset/runtime-loader assistance in an adapter.

    Copying the qemu-user emulator itself is ordinary execution setup.  A
    non-qemu host file copied into the firmware rootfs, or an explicit
    ``LD_PRELOAD`` (directly or via QEMU_SET_ENV), makes the dynamic run
    runtime-assisted even when no support/runtime profile was used.
    """
    assets = []
    env_overrides = []
    if not isinstance(adapter, dict):
        adapter = {}
    for action in adapter.get("actions") or []:
        if not isinstance(action, dict):
            continue
        action_name = str(action.get("name") or "")
        for step in action.get("steps") or []:
            if not isinstance(step, dict):
                continue
            args = step.get("args") or {}
            if not isinstance(args, dict):
                continue
            if step.get("kind") == "copy_host_file":
                src = str(args.get("src") or "")
                dst = str(args.get("dst") or "")
                if (Path(src).name.startswith("qemu-")
                        or Path(dst).name.startswith("qemu-")):
                    continue
                if src or dst:
                    assets.append({"action": action_name, "src": src,
                                   "dst": dst})
            elif step.get("kind") == "start_process":
                env = args.get("env")
                if not isinstance(env, dict):
                    continue
                for key, value in env.items():
                    text = str(value or "")
                    if str(key) == "LD_PRELOAD" or (
                            str(key) == "QEMU_SET_ENV"
                            and "LD_PRELOAD" in text):
                        env_overrides.append({
                            "action": action_name,
                            "argv": [str(item) for item in
                                     (args.get("argv") or [])],
                            "key": str(key),
                            "value": text,
                        })
    return {
        "runtime_assisted": bool(assets or env_overrides),
        "source": "accepted_adapter",
        "assets": assets,
        "env_overrides": env_overrides,
    }


def _with_dynamic_audit(profile_meta, result, coverage_feedback,
                        accepted_adapter=None):
    """Merge dynamic-stage profile/coverage facts into pipeline metadata."""
    out = dict(profile_meta)
    records = [r for r in (result.get("records") or [])
               if isinstance(r, dict)]
    dynamic_profiles = sorted({
        str(r.get("dynamic_profile")) for r in records
        if r.get("dynamic_profile")})
    if not dynamic_profiles and result.get("dynamic_profiles_used"):
        dynamic_profiles = sorted({
            str(name) for name in result.get("dynamic_profiles_used") or []
            if name})
    out["dynamic_support_profile_enabled"] = result.get(
        "dynamic_support_profile_enabled")
    out["dynamic_profiles_used"] = dynamic_profiles
    out["coverage_feedback"] = result.get(
        "coverage_feedback") or {"enabled": bool(coverage_feedback)}
    out["profile_assisted"] = bool(
        profile_meta.get("profile_assisted") or dynamic_profiles)
    adapter = (accepted_adapter if accepted_adapter is not None
               else result.get("accepted_adapter"))
    assistance = runtime_assistance(adapter)
    out["runtime_assisted"] = assistance["runtime_assisted"]
    out["runtime_assistance"] = {
        "source": assistance["source"],
        "assets": assistance["assets"],
        "env_overrides": assistance["env_overrides"],
    }
    return out


def _finalize_conditions(result):
    if isinstance(result.get("run_conditions"), dict):
        result["run_conditions"] = run_conditions.with_pipeline(
            result["run_conditions"], result.get("pipeline") or {})
    return result


def _discovery_artifacts(outdir, discovery):
    _write_json(outdir / "discovery.json", discovery)


def _record_rootfs_preflight(outdir, rootfs, log):
    report = rootfs_preflight.check_rootfs(rootfs)
    _write_json(outdir / "rootfs-preflight.json", report)
    if report.get("status") != "ok":
        summary = report.get("summary") or {}
        log(f"[pipeline] rootfs preflight: {report.get('status')} "
            f"errors={summary.get('error', 0)} "
            f"warnings={summary.get('warning', 0)}")
    return report


def _firmagent_targets(result, max_folders):
    records = [record for record in (result.get("records") or [])
               if isinstance(record, dict)]
    targets = [record for record in records
               if record.get("status") != "positive"
               and isinstance(record.get("folder"), str)
               and record.get("folder")]
    return targets[:max(0, int(max_folders))]


def _firmagent_folder_name(value):
    if not isinstance(value, str) or not value:
        return None
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        return None
    return value


def _firmagent_dest_name(value):
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value)).strip("._")
    return name or "folder"


def _firmagent_assist_folder(folder, chat, *, max_candidates, include_taint,
                             model_name, log=print):
    """Run the existing LLM PoC/taint helper on one local report folder."""
    from mango.dynamic import dynamic_poc_assist
    folder = Path(folder)
    try:
        document = dynamic_poc_assist.suggest_for_folder(
            folder, chat, max_chains=1,
            max_candidates=max(1, int(max_candidates)),
            include_taint=bool(include_taint), model_name=model_name,
            log=log)
    except ValueError as exc:
        return {"status": "skipped", "reason": str(exc)}
    except Exception as exc:                               # noqa: BLE001
        return {"status": "error",
                "error": f"{type(exc).__name__}: {exc}"}
    chains = []
    for chain in document.get("chains") or []:
        if not isinstance(chain, dict):
            continue
        analysis = chain.get("taint_analysis") or {}
        chains.append({
            "chain_index": chain.get("chain_index"),
            "function": chain.get("function"),
            "verdict": chain.get("verdict"),
            "candidate_count": len(chain.get("candidates") or []),
            "model_error": chain.get("model_error") or "",
            "taint": {
                "taint": analysis.get("taint"),
                "confidence": analysis.get("confidence"),
                "reason": analysis.get("reason"),
            } if analysis else None,
            "taint_error": chain.get("taint_error") or "",
        })
    return {
        "status": "suggested",
        "mode": "llm-proposals-only",
        "verified": False,
        "counts": document.get("counts") or {},
        "chains": chains,
        "poc_assist": str(folder / "poc-assist.json"),
    }


def _firmagent_assemble(outdir, entries, *, mode, max_folders,
                        max_candidates, include_taint, model_name):
    counts = {
        "folders_considered": len(entries),
        "candidates_valid": 0, "candidates_rejected": 0,
        "candidates_verified": 0, "candidates_positive": 0,
    }
    for entry in entries:
        for key in ("candidates_valid", "candidates_rejected",
                    "candidates_verified", "candidates_positive"):
            counts[key] += int((entry.get("counts") or {}).get(key) or 0)
    limitations = [
        "Model suggestions are untrusted candidates, not vulnerability evidence; "
        "only deterministic verification that observes a crash or effect counts.",
        "This stage does not modify dynamic.json, coverage-feedback.json, or "
        "run_conditions, and it does not run verify_for_folder.",
    ]
    if mode == "ssh-host-copy":
        limitations.append(
            "Host-side LLM proposals for SSH runs are generated from copied "
            "evidence; the remote service is not re-executed by this stage.")
    document = {
        "schema": "mango-firmagent-assist/1",
        "enabled": True,
        "mode": mode,
        "verified": False,
        "include_taint": bool(include_taint),
        "model": model_name or "",
        "max_folders": max_folders,
        "max_candidates": max_candidates,
        "counts": counts,
        "folders": entries,
        "limitations": limitations,
    }
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    _write_json(outdir / "firmagent-assist.json", document)
    return document


def _run_firmagent_assist_local(reports, result, chat, outdir, *,
                                max_folders=2, max_candidates=2,
                                include_taint=True, model_name=None,
                                log=print):
    entries = []
    for record in _firmagent_targets(result, max_folders):
        name = _firmagent_folder_name(record.get("folder"))
        if not name:
            entries.append({"status": "skipped", "folder": record.get("folder"),
                            "reason": "invalid folder name"})
            continue
        folder = Path(reports) / name
        if not (folder / "dynamic.json").is_file():
            entries.append({"status": "skipped", "folder": name,
                            "reason": "no dynamic.json"})
            continue
        entry = _firmagent_assist_folder(
            folder, chat, max_candidates=max_candidates,
            include_taint=include_taint, model_name=model_name, log=log)
        entry["folder"] = name
        entries.append(entry)
    return _firmagent_assemble(
        outdir, entries, mode="local", max_folders=max_folders,
        max_candidates=max_candidates, include_taint=include_taint,
        model_name=model_name)


def _fetch_remote_assist_bytes(remote, remote_path, timeout=60):
    rc, out, _err = remote.run(
        "base64 -w0 " + shlex.quote(remote_path), timeout=timeout)
    if rc != 0 or not out.strip():
        return None
    try:
        return base64.b64decode(out.strip())
    except Exception:                                      # noqa: BLE001
        return None


def _fetch_remote_assist_folder(remote, reports, folder_name, destination):
    destination = Path(destination)
    base = posixpath.join(str(reports), folder_name)
    fetched = []
    for name in ("dynamic.json", "report.json", "coverage-feedback.json",
                 "reachability.json"):
        data = _fetch_remote_assist_bytes(
            remote, posixpath.join(base, name))
        if data is None:
            continue
        destination.mkdir(parents=True, exist_ok=True)
        (destination / name).write_bytes(data)
        fetched.append(name)
    return fetched


def _run_firmagent_assist_remote(remote, reports, result, chat, outdir, *,
                                 max_folders=2, max_candidates=2,
                                 include_taint=True, model_name=None,
                                 log=print):
    outdir = Path(outdir)
    entries = []
    for record in _firmagent_targets(result, max_folders):
        name = _firmagent_folder_name(record.get("folder"))
        if not name:
            entries.append({"status": "skipped", "folder": record.get("folder"),
                            "reason": "invalid folder name"})
            continue
        destination = (outdir / "firmagent-assist" /
                       _firmagent_dest_name(name))
        fetched = _fetch_remote_assist_folder(
            remote, reports, name, destination)
        if "dynamic.json" not in fetched or "report.json" not in fetched:
            entries.append({
                "status": "skipped", "folder": name,
                "remote_folder": posixpath.join(str(reports), name),
                "reason": "remote dynamic.json/report.json unavailable",
                "fetched": fetched,
            })
            continue
        entry = _firmagent_assist_folder(
            destination, chat, max_candidates=max_candidates,
            include_taint=include_taint, model_name=model_name, log=log)
        entry.update({
            "folder": name,
            "remote_folder": posixpath.join(str(reports), name),
            "fetched": fetched,
            "host_copy": str(destination),
        })
        entries.append(entry)
    document = _firmagent_assemble(
        outdir, entries, mode="ssh-host-copy", max_folders=max_folders,
        max_candidates=max_candidates, include_taint=include_taint,
        model_name=model_name)
    document["source_reports"] = str(reports)
    _write_json(outdir / "firmagent-assist.json", document)
    return document


def run_local_pipeline(rootfs, reports, binary, config_path, *, outdir,
                       acceptance=None, hints=None, host=None, port=80,
                       arch="mips", timeout=4.0, max_payloads=6,
                       auto_endpoint=True, max_rounds=4, max_calls=8,
                       max_total_tokens=60000, repair_max_tokens=3000,
                       chat=None, evidence_dir=None, auto_hints_enabled=True,
                       log=print, use_support_profile=True,
                       use_runtime_profiles=True, coverage_feedback=True,
                       init_runtime_probe=True, firmagent_assist=False,
                       init_probe_timeout=8.0,
                       init_probe_settle=2.0,
                       init_probe_max_commands=8,
                       init_probe_wait_timeout=20.0,
                       firmagent_assist_max_folders=2,
                       firmagent_assist_max_candidates=2,
                       firmagent_assist_include_taint=True,
                       service_identity_gate=False,
                       service_identity_record=False,
                       capture_log=None):
    """Run the whole fresh loop in-process on the machine owning rootfs."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    config = json.loads(Path(config_path).read_text(encoding="utf-8-sig"))
    _load_api_key(config)
    preflight = _record_rootfs_preflight(outdir, rootfs, log)
    discovery = runner.discover_runtime_adapter(
        rootfs, config_path, log=log,
        use_support_profile=use_support_profile,
        use_runtime_profiles=use_runtime_profiles)
    staged_used = discovery.get("staged") or {}
    profile_meta = {
        "support_profile_used": bool(staged_used.get("support_profile")),
        "runtime_profiles_used": len(
            (staged_used.get("briefing") or {}).get("runtime_profiles") or []),
        "profile_assisted": bool(staged_used.get("support_profile")) or bool(
            (staged_used.get("briefing") or {}).get("runtime_profiles")),
    }
    _discovery_artifacts(outdir, discovery)
    if discovery.get("status") != "adapter_proposed" or not discovery.get("adapter"):
        result = {"schema": "mango-new-firmware-pipeline/1",
                  "stage": "discovery_failed",
                  "status": discovery.get("status"),
                  "error": discovery.get("error")}
        _write_json(outdir / "result.json", result)
        return result

    staged = discovery["staged"]
    proposed = discovery["adapter"]
    hints_source = None
    if hints is None and auto_hints_enabled:
        hints, hints_source = auto_hints(rootfs, evidence_dir)
        if hints_source:
            log(f"[pipeline] auto hints: {len(hints)} from {hints_source}")
    if hints:
        staged.setdefault("facts", {}).setdefault(
            "environment_hints", []).extend(str(x) for x in hints)
    if acceptance is None:
        acceptance = derive_acceptance(proposed)
        if acceptance:
            log("[pipeline] auto acceptance: last HTTP 200 + auth guard")
    acceptance = _acceptance_or_error(acceptance, proposed)
    if not acceptance:
        result = {"schema": "mango-new-firmware-pipeline/1",
                  "stage": "acceptance_required",
                  "error": "composer provided no acceptance; pass --acceptance-file"}
        _write_json(outdir / "result.json", result)
        return result
    _write_json(outdir / "staged.json", staged)
    _write_json(outdir / "proposed-adapter.json", proposed)
    _write_json(outdir / "hints.json", hints or [])
    chat = chat or _make_chat(
        config, outdir / "repair-ledger.json", max_calls, max_total_tokens)
    result = runner.run_new_firmware_with_repair(
        rootfs, reports, binary, str(outdir / "staged.json"),
        str(outdir / "proposed-adapter.json"), host=host, port=port,
        arch=arch, timeout=timeout, max_payloads=max_payloads,
        auto_endpoint=auto_endpoint, chat=chat, max_rounds=max_rounds,
        acceptance=acceptance, repair_max_tokens=repair_max_tokens,
        use_support_profile=use_support_profile,
        coverage_feedback=coverage_feedback,
        capture_log=capture_log,
        init_runtime_probe=init_runtime_probe,
        init_probe_timeout=init_probe_timeout,
        init_probe_settle=init_probe_settle,
        init_probe_max_commands=init_probe_max_commands,
        init_probe_wait_timeout=init_probe_wait_timeout,
        service_identity_gate=service_identity_gate,
        service_identity_record=service_identity_record, log=log)
    profile_meta = _with_dynamic_audit(
        profile_meta, result, coverage_feedback,
        result.get("accepted_adapter"))
    if firmagent_assist and result.get("stage") == "dynamic_done":
        try:
            result["firmagent_assist"] = _run_firmagent_assist_local(
                reports, result, chat, outdir,
                max_folders=firmagent_assist_max_folders,
                max_candidates=firmagent_assist_max_candidates,
                include_taint=firmagent_assist_include_taint,
                model_name=config.get("llm_model") or None, log=log)
        except Exception as exc:                           # noqa: BLE001
            result["firmagent_assist"] = {
                "schema": "mango-firmagent-assist/1", "enabled": True,
                "mode": "local", "verified": False,
                "error": f"{type(exc).__name__}: {exc}", "folders": []}
            log(f"[pipeline] firmagent assist failed: "
                f"{result['firmagent_assist']['error']}")
    result["pipeline"] = {
        "schema": "mango-new-firmware-pipeline/1",
        "mode": "local",
        "discovery_status": "adapter_proposed",
        "proposed_actions": len(proposed.get("actions") or []),
        "hints": len(hints or []),
        "hints_source": hints_source,
        "budget": _budget_summary(chat),
        **profile_meta,
        "auto_hints_used": bool(hints_source),
        "init_runtime_probe_enabled": bool(init_runtime_probe),
    }
    _finalize_conditions(result)
    result["rootfs_preflight"] = preflight
    if result.get("accepted_adapter"):
        _write_json(outdir / "accepted-adapter.json", result["accepted_adapter"])
    _write_json(outdir / "repair.json", result)
    _write_json(outdir / "result.json", result)
    return result


class SSHRemote:
    """Small ssh/stdin helper (bash -s); auth comes from the normal ssh setup."""

    def __init__(self, target, *, known_hosts=None, ssh_key=None):
        self.target = target
        self.known_hosts = known_hosts
        self.ssh_key = ssh_key

    def run(self, script, timeout=420):
        args = ["ssh", "-o", "StrictHostKeyChecking=no"]
        if self.ssh_key:
            args += ["-i", str(self.ssh_key)]
        if self.known_hosts:
            args += ["-o", f"UserKnownHostsFile={self.known_hosts}"]
        args += [self.target, "bash -s"]
        proc = subprocess.run(
            args, input=script.replace("\r\n", "\n").encode("utf-8"),
            capture_output=True, timeout=timeout)
        return (proc.returncode,
                proc.stdout.decode("utf-8", "replace"),
                proc.stderr.decode("utf-8", "replace"))


def _sudo_script(password, command):
    if password:
        return ("printf '%s\\n' " + shlex.quote(password) +
                " | sudo -S -p '' bash -c " + shlex.quote(command))
    return "sudo -n bash -c " + shlex.quote(command)


def _bracket_regex(path):
    escaped = re.escape(path)
    first = re.escape(path[0]) if path else "."
    return "[" + first + "]" + escaped[1:]


def _cleanup_remote(remote, remote_rootfs, port, interfaces, wait_paths,
                    password, log=print):
    commands = [
        "umount -l " + shlex.quote(remote_rootfs + "/proc") + " 2>/dev/null || true",
        "umount -l " + shlex.quote(remote_rootfs + "/sys") + " 2>/dev/null || true",
        "rm -rf " + shlex.quote(remote_rootfs + ".snapshot"),
    ]
    if remote_rootfs:
        commands.append(
            "pkill -f -- " + shlex.quote(_bracket_regex(remote_rootfs) + "/qemu-") +
            " || true")
    if port:
        commands.append(f"fuser -k {int(port)}/tcp 2>/dev/null || true")
    for name in interfaces or []:
        commands.append("ip link del " + shlex.quote(str(name)) +
                        " 2>/dev/null || true")
    for path in wait_paths or []:
        stripped = str(path).lstrip("/")
        if stripped and ".." not in stripped.split("/"):
            commands.append("rm -f " +
                            shlex.quote(posixpath.join(remote_rootfs, stripped)) +
                            " 2>/dev/null || true")
    script = "\n".join(
        _sudo_script(password, cmd) for cmd in commands) + "\nsleep 3\n"
    rc, out, err = remote.run(script, timeout=120)
    if rc != 0:
        log(f"[pipeline] remote cleanup rc={rc}: {err.strip()[-300:]}")
    return rc


_REMOTE_ADAPTER = "/tmp/mango-new-firmware-adapter.json"
_REMOTE_RESULT = "/tmp/mango-new-firmware-adapter-result.json"
_REMOTE_RESULT_LOG = "/tmp/mango-new-firmware-adapter.log"
_REMOTE_DYNAMIC = "/tmp/mango-new-firmware-dynamic.json"
_REMOTE_DYNAMIC_LOG = "/tmp/mango-new-firmware-dynamic.log"
_REMOTE_INIT_PROBE = "/tmp/mango-new-firmware-init-probe.json"
_REMOTE_INIT_PROBE_LOG = "/tmp/mango-new-firmware-init-probe.log"


def _host_source_allowlist(adapter):
    """Directories for copy_host_file sources that live under /home on the VM."""
    sources = set()
    for action in (adapter or {}).get("actions") or []:
        for step in action.get("steps") or []:
            if step.get("kind") != "copy_host_file":
                continue
            src = str((step.get("args") or {}).get("src") or "")
            if src.startswith("/home/"):
                sources.add(posixpath.dirname(src).rstrip("/") + "/")
    return sorted(sources)


def _make_remote_attempt(remote, *, remote_rootfs, remote_repo, password,
                         attempt_timeout=240, log=print):
    def attempt(adapter):
        payload = base64.b64encode(json.dumps(
            adapter, ensure_ascii=False).encode("utf-8")).decode("ascii")
        allow_flags = "".join(
            " --allow-host-source " + shlex.quote(path)
            for path in _host_source_allowlist(adapter))
        command = (
            "env PYTHONPATH=" + shlex.quote(remote_repo) +
            " timeout " + str(int(attempt_timeout)) +
            " python3 -m mango.dynamic.adapter_executor" +
            " --rootfs " + shlex.quote(remote_rootfs) +
            " --adapter " + shlex.quote(_REMOTE_ADAPTER) +
            " --timeout 30" +
            allow_flags +
            " --snapshot --result " + shlex.quote(_REMOTE_RESULT) +
            " > " + shlex.quote(_REMOTE_RESULT_LOG) + " 2>&1")
        remote_paths = [
            _REMOTE_ADAPTER, _REMOTE_RESULT, _REMOTE_RESULT_LOG]
        cleanup = _sudo_script(
            password, "rm -f " + " ".join(shlex.quote(p)
                                           for p in remote_paths))
        script = (
            cleanup + "\n" +
            "printf '%s' " + shlex.quote(payload) +
            " | base64 -d > " + shlex.quote(_REMOTE_ADAPTER) + "\n" +
            "if [ ! -s " + shlex.quote(_REMOTE_ADAPTER) + " ]; then\n" +
            "  echo ADAPTER_WRITE_FAILED; exit 2\n" +
            "fi\n" +
            _sudo_script(password, command) + "\n" +
            "echo RC=$?\n")
        rc, out, err = remote.run(script, timeout=attempt_timeout + 30)
        rc2, raw, err2 = remote.run(
            "cat " + shlex.quote(_REMOTE_RESULT), timeout=30)
        try:
            result = json.loads(raw)
        except Exception:
            result = {"status": "remote_error",
                      "stdout_tail": out[-1000:], "stderr_tail": err[-1000:]}
        result["_remote_rc"] = rc
        log(f"[pipeline] attempt: {result.get('status')} "
            f"{result.get('failed_action') or ''}")
        return result
    return attempt


def _make_remote_init_probe(remote, *, remote_rootfs, remote_repo, password,
                            timeout=180, settle=2.0, max_commands=8,
                            probe_timeout=8.0,
                            log=print):
    """Return an AutoRepairLoop probe callback that runs on the VM."""
    def probe(wait_for=None, wait_timeout=20.0):
        conditions = [item for item in (wait_for or [])
                      if isinstance(item, dict)]
        wait_flags = []
        ports = [item for item in conditions if item.get("kind") == "port"]
        if ports:
            first = ports[0]
            wait_flags += ["--wait-port", str(int(first.get("port") or 80))]
            host = str(first.get("host") or "")
            if host:
                wait_flags += ["--wait-host", shlex.quote(host)]
            for binary in first.get("expected_binaries") or []:
                wait_flags += ["--wait-binary", shlex.quote(str(binary))]
        for item in conditions:
            if item.get("kind") == "path" and item.get("path"):
                wait_flags += ["--wait-path", shlex.quote(str(item["path"]))]
        if wait_flags:
            wait_flags += ["--wait-timeout", str(float(
                wait_timeout if wait_timeout is not None else 20.0))]
            wait_flags += ["--wait-match", "any"]
        wait_text = (" " + " ".join(wait_flags)) if wait_flags else ""
        command = (
            "env PYTHONPATH=" + shlex.quote(remote_repo) +
            " timeout " + str(int(timeout)) +
            " python3 -B -m mango.dynamic.init_runtime" +
            " --rootfs " + shlex.quote(remote_rootfs) +
            " --timeout " + str(float(probe_timeout)) +
            " --settle " + str(float(settle)) +
            " --max-commands " + str(int(max_commands)) +
            wait_text +
            " --snapshot --json-out " + shlex.quote(_REMOTE_INIT_PROBE) +
            " > " + shlex.quote(_REMOTE_INIT_PROBE_LOG) + " 2>&1")
        remote_paths = [_REMOTE_INIT_PROBE, _REMOTE_INIT_PROBE_LOG]
        cleanup_paths = remote_paths + [remote_rootfs + ".snapshot"]
        cleanup = _sudo_script(
            password, "rm -rf " + " ".join(
                shlex.quote(path) for path in cleanup_paths))
        script = (
            cleanup + "\n" +
            _sudo_script(password, command) + "\n" +
            "echo RC=$?\n")
        rc, out, err = remote.run(script, timeout=timeout + 30)
        rc2, raw, err2 = remote.run(
            "cat " + shlex.quote(_REMOTE_INIT_PROBE), timeout=30)
        try:
            result = json.loads(raw)
        except Exception:
            _, tail, _ = remote.run(
                "tail -80 " + shlex.quote(_REMOTE_INIT_PROBE_LOG),
                timeout=30)
            result = {
                "schema": "mango-init-runtime/1", "status": "remote_error",
                "error": (tail or err or out)[-2000:],
            }
        remote.run(cleanup, timeout=30)
        log(f"[pipeline] init runtime probe: {result.get('status')}")
        return result
    return probe


def _remote_dynamic(remote, *, remote_rootfs, reports, binary, accepted_adapter,
                    remote_repo, password, host, port, arch, timeout,
                    max_payloads, auto_endpoint, dynamic_timeout,
                    use_support_profile=True, coverage_feedback=False,
                    service_identity_gate=False,
                    service_identity_record=False, capture_log=None,
                    log=print):
    if host is None:
        host, _ = runner.adapter_host_port(accepted_adapter, default_port=port)
        log(f"[pipeline] effective dynamic host: {host}")
    payload = base64.b64encode(json.dumps(
        accepted_adapter, ensure_ascii=False).encode("utf-8")).decode("ascii")
    accepted_path = "/tmp/mango-new-firmware-accepted.json"
    command = (
        "env PYTHONPATH=" + shlex.quote(remote_repo) +
        " timeout " + str(int(dynamic_timeout)) +
        " python3 -u -m mango.dynamic.new_firmware_runner" +
        " --rootfs " + shlex.quote(remote_rootfs) +
        " --reports " + shlex.quote(str(reports)) +
        " --binary " + shlex.quote(str(binary)) +
        " --adapter " + shlex.quote(accepted_path) +
        " --assume-live" +
        " --host " + shlex.quote(str(host)) +
        " --port " + str(int(port)) +
        " --arch " + shlex.quote(str(arch)) +
        " --timeout " + str(timeout) +
        " --max-payloads " + str(int(max_payloads)) +
        (" --no-auto-endpoint" if not auto_endpoint else "") +
        (" --no-support-profile" if not use_support_profile else "") +
        (" --coverage-feedback" if coverage_feedback else "") +
        (" --capture-log " + shlex.quote(str(capture_log))
         if capture_log else "") +
        (" --service-identity-gate" if service_identity_gate else "") +
        (" --service-identity-record" if service_identity_record else "") +
        " --out " + shlex.quote(_REMOTE_DYNAMIC) +
        " > " + shlex.quote(_REMOTE_DYNAMIC_LOG) + " 2>&1")
    remote_paths = [accepted_path, _REMOTE_DYNAMIC, _REMOTE_DYNAMIC_LOG]
    cleanup = _sudo_script(
        password, "rm -f " + " ".join(shlex.quote(p)
                                       for p in remote_paths))
    script = (
        cleanup + "\n" +
        "printf '%s' " + shlex.quote(payload) +
        " | base64 -d > " + shlex.quote(accepted_path) + "\n" +
        "if [ ! -s " + shlex.quote(accepted_path) + " ]; then\n" +
        "  echo ACCEPTED_WRITE_FAILED; exit 2\n" +
        "fi\n" +
        _sudo_script(password, command) + "\n" +
        "echo RC=$?\n")
    rc, out, err = remote.run(script, timeout=dynamic_timeout + 30)
    rcs = re.findall(r"RC=(\d+)", out)
    remote_rc = int(rcs[-1]) if rcs else None
    if rc != 0 or (remote_rc not in (0, None)):
        _, logtail, _ = remote.run(
            "tail -80 " + shlex.quote(_REMOTE_DYNAMIC_LOG), timeout=30)
        result = {"schema": "mango-new-firmware-pipeline/1",
                  "stage": "dynamic_remote_failed",
                  "status": "dynamic_remote_failed",
                  "remote_rc": remote_rc if remote_rc is not None else rc,
                  "remote_log_tail": logtail[-4000:],
                  "stderr_tail": err[-1000:]}
        log(f"[pipeline] remote dynamic stage: {result['stage']}")
        return result
    rc2, raw, err2 = remote.run(
        "cat " + shlex.quote(_REMOTE_DYNAMIC), timeout=30)
    try:
        result = json.loads(raw)
    except Exception:
        rc3, logtail, _ = remote.run(
            "tail -80 " + shlex.quote(_REMOTE_DYNAMIC_LOG), timeout=30)
        result = {"schema": "mango-new-firmware-pipeline/1",
                  "stage": "dynamic_remote_failed",
                  "status": "dynamic_remote_failed",
                  "remote_rc": rc,
                  "remote_log_tail": logtail[-4000:],
                  "stderr_tail": err[-1000:]}
    if result.get("stage") != "dynamic_done" and "remote_log_tail" not in result:
        try:
            _, logtail, _ = remote.run(
                "tail -40 " + shlex.quote(_REMOTE_DYNAMIC_LOG), timeout=30)
            result["remote_log_tail"] = logtail[-2500:]
        except Exception:
            pass
    log(f"[pipeline] remote dynamic stage: {result.get('stage')}")
    return result


def run_ssh_pipeline(rootfs, remote_rootfs, reports, binary, config_path, *,
                     outdir, ssh_target, remote_repo, sudo_password=None,
                     known_hosts=None, acceptance=None, hints=None,
                     ssh_key=None, stop_after_adapter=False,
                     host=None, port=80, arch="mips", timeout=4.0,
                     max_payloads=6, auto_endpoint=True, max_rounds=4,
                     max_calls=8, max_total_tokens=60000,
                     repair_max_tokens=3000, attempt_timeout=240,
                     dynamic_timeout=300, chat=None, evidence_dir=None,
                     auto_hints_enabled=True, log=print,
                     use_support_profile=True, use_runtime_profiles=True,
                     coverage_feedback=True, init_runtime_probe=True,
                     init_probe_timeout=8.0,
                     init_probe_wrapper_timeout=180,
                     init_probe_settle=2.0,
                     init_probe_max_commands=8,
                     init_probe_wait_timeout=20.0,
                     firmagent_assist=False,
                     firmagent_assist_max_folders=2,
                     firmagent_assist_max_candidates=2,
                     firmagent_assist_include_taint=True,
                     service_identity_gate=False,
                     service_identity_record=False,
                     capture_log=None):
    """DeepSeek/discovery on the host; AdapterExecutor + dynamic on the VM."""
    from mango.dynamic.repair_loop import AutoRepairLoop

    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    config = json.loads(Path(config_path).read_text(encoding="utf-8-sig"))
    _load_api_key(config)
    preflight = _record_rootfs_preflight(outdir, rootfs, log)
    discovery = runner.discover_runtime_adapter(
        rootfs, config_path, log=log,
        use_support_profile=use_support_profile,
        use_runtime_profiles=use_runtime_profiles)
    staged_used = discovery.get("staged") or {}
    profile_meta = {
        "support_profile_used": bool(staged_used.get("support_profile")),
        "runtime_profiles_used": len(
            (staged_used.get("briefing") or {}).get("runtime_profiles") or []),
        "profile_assisted": bool(staged_used.get("support_profile")) or bool(
            (staged_used.get("briefing") or {}).get("runtime_profiles")),
    }
    _discovery_artifacts(outdir, discovery)
    if discovery.get("status") != "adapter_proposed" or not discovery.get("adapter"):
        result = {"schema": "mango-new-firmware-pipeline/1",
                  "stage": "discovery_failed",
                  "status": discovery.get("status"),
                  "error": discovery.get("error")}
        _write_json(outdir / "result.json", result)
        return result

    staged = discovery["staged"]
    proposed = discovery["adapter"]
    hints_source = None
    if hints is None and auto_hints_enabled:
        hints, hints_source = auto_hints(rootfs, evidence_dir)
        if hints_source:
            log(f"[pipeline] auto hints: {len(hints)} from {hints_source}")
    if hints:
        staged.setdefault("facts", {}).setdefault(
            "environment_hints", []).extend(str(x) for x in hints)
    if acceptance is None:
        acceptance = derive_acceptance(proposed)
        if acceptance:
            log("[pipeline] auto acceptance: last HTTP 200 + auth guard")
    acceptance = _acceptance_or_error(acceptance, proposed)
    if not acceptance:
        result = {"schema": "mango-new-firmware-pipeline/1",
                  "stage": "acceptance_required",
                  "error": "composer provided no acceptance; pass --acceptance-file"}
        _write_json(outdir / "result.json", result)
        return result
    _write_json(outdir / "staged.json", staged)
    _write_json(outdir / "proposed-adapter.json", proposed)
    _write_json(outdir / "hints.json", hints or [])
    chat = chat or _make_chat(
        config, outdir / "repair-ledger.json", max_calls, max_total_tokens)
    remote = SSHRemote(ssh_target, known_hosts=known_hosts, ssh_key=ssh_key)
    interfaces = set(_adapter_interface_names(proposed))
    wait_paths = set(_adapter_wait_paths(proposed))
    _cleanup_remote(remote, remote_rootfs, port, interfaces, wait_paths,
                    sudo_password, log=log)
    prepared = _make_remote_attempt(
        remote, remote_rootfs=remote_rootfs, remote_repo=remote_repo,
        password=sudo_password, attempt_timeout=attempt_timeout, log=log)
    init_probe_fn = None
    if init_runtime_probe:
        init_probe_fn = _make_remote_init_probe(
            remote, remote_rootfs=remote_rootfs, remote_repo=remote_repo,
            password=sudo_password, timeout=init_probe_wrapper_timeout,
            settle=init_probe_settle, max_commands=init_probe_max_commands,
            probe_timeout=init_probe_timeout, log=log)
    loop = AutoRepairLoop(
        remote_rootfs, staged, proposed, chat, max_rounds=max_rounds,
        max_tokens=repair_max_tokens, log=log, attempt_fn=prepared,
        acceptance=acceptance, probe_rootfs=rootfs,
        init_runtime_probe=init_runtime_probe, init_probe_fn=init_probe_fn,
        init_probe_timeout=init_probe_timeout,
        init_probe_settle=init_probe_settle,
        init_probe_max_commands=init_probe_max_commands,
        init_probe_wait_timeout=init_probe_wait_timeout,
        service_binaries=runner.service_binary_paths(remote_rootfs, binary))
    repaired = loop.run()
    _write_json(outdir / "repair.json", repaired)
    if repaired.get("status") != "accepted":
        result = {"schema": "mango-new-firmware-pipeline/1",
                  "stage": "runtime_repair_failed",
                  "status": "runtime_repair_failed",
                  "init_runtime_probe": runner._latest_init_probe(repaired),
                  "runtime_repair": {k: repaired.get(k) for k in
                                     ("status", "rounds", "elapsed_s",
                                      "repair_history", "trace")}}
        _write_json(outdir / "result.json", result)
        return result

    accepted = repaired.get("accepted_adapter") or repaired.get("adapter")
    _write_json(outdir / "accepted-adapter.json", accepted)
    if stop_after_adapter:
        result = {
            "schema": "mango-new-firmware-pipeline/1",
            "mode": "ssh",
            "stage": "adapter_accepted",
            "status": "accepted",
            "accepted_adapter": accepted,
            "accepted_adapter_path": str(outdir / "accepted-adapter.json"),
            "runtime_repair": {
                "status": repaired.get("status"),
                "rounds": repaired.get("rounds"),
                "elapsed_s": repaired.get("elapsed_s"),
            },
            "init_runtime_probe": runner._latest_init_probe(repaired),
            "pipeline": {
                "discovery_status": "adapter_proposed",
                "proposed_actions": len(proposed.get("actions") or []),
                "hints": len(hints or []), "hints_source": hints_source,
                "budget": _budget_summary(chat),
                **profile_meta,
                "auto_hints_used": bool(hints_source),
                "stop_after_adapter": True,
            },
        }
        _write_json(outdir / "result.json", result)
        return result
    # The accepted attempt left the service live; run dynamic against it now.
    # (Do not re-execute the accepted adapter: copy_host_file would hit a busy
    # running qemu image and it would also waste the startup work.)
    result = _remote_dynamic(
        remote, remote_rootfs=remote_rootfs, reports=reports, binary=binary,
        accepted_adapter=accepted, remote_repo=remote_repo,
        password=sudo_password, host=host, port=port, arch=arch,
        timeout=timeout, max_payloads=max_payloads,
        auto_endpoint=auto_endpoint, dynamic_timeout=dynamic_timeout,
        use_support_profile=use_support_profile,
        coverage_feedback=coverage_feedback,
        service_identity_gate=service_identity_gate,
        service_identity_record=service_identity_record,
        capture_log=capture_log, log=log)
    result["init_runtime_probe"] = runner._latest_init_probe(repaired)
    if firmagent_assist and result.get("stage") == "dynamic_done":
        try:
            result["firmagent_assist"] = _run_firmagent_assist_remote(
                remote, reports, result, chat, outdir,
                max_folders=firmagent_assist_max_folders,
                max_candidates=firmagent_assist_max_candidates,
                include_taint=firmagent_assist_include_taint,
                model_name=config.get("llm_model") or None, log=log)
        except Exception as exc:                           # noqa: BLE001
            result["firmagent_assist"] = {
                "schema": "mango-firmagent-assist/1", "enabled": True,
                "mode": "ssh-host-copy", "verified": False,
                "error": f"{type(exc).__name__}: {exc}", "folders": []}
            log(f"[pipeline] firmagent assist failed: "
                f"{result['firmagent_assist']['error']}")
    profile_meta = _with_dynamic_audit(
        profile_meta, result, coverage_feedback, accepted)
    result["runtime_repair"] = {
        "status": repaired.get("status"), "rounds": repaired.get("rounds"),
        "elapsed_s": repaired.get("elapsed_s")}
    result["pipeline"] = {
        "schema": "mango-new-firmware-pipeline/1", "mode": "ssh",
        "discovery_status": "adapter_proposed",
        "proposed_actions": len(proposed.get("actions") or []),
        "hints": len(hints or []), "hints_source": hints_source,
        "budget": _budget_summary(chat),
        **profile_meta,
        "auto_hints_used": bool(hints_source),
        "init_runtime_probe_enabled": bool(init_runtime_probe),
    }
    if isinstance(result.get("run_conditions"), dict):
        canonical = result["run_conditions"].setdefault("canonical", {})
        canonical["init_probe"] = {
            "timeout": init_probe_timeout,
            "settle": init_probe_settle,
            "max_commands": init_probe_max_commands,
            "wait_timeout": init_probe_wait_timeout,
            "wrapper_timeout": init_probe_wrapper_timeout,
        }
        dynamic = canonical.setdefault("dynamic", {})
        dynamic["capture_log_enabled"] = bool(capture_log)
        dynamic["capture_log_path"] = str(capture_log) if capture_log else None
    _finalize_conditions(result)
    result["rootfs_preflight"] = preflight
    _write_json(outdir / "result.json", result)
    return result

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rootfs", required=True,
                   help="rootfs readable on this host for Stage1/Composer")
    p.add_argument("--remote-rootfs",
                   help="rootfs path on the VM (SSH mode; default=--rootfs)")
    p.add_argument("--reports", required=True,
                   help="reports path (local mode: local; SSH mode: VM path)")
    p.add_argument("--binary", required=True,
                   help="binary path (local mode: local; SSH mode: VM path)")
    p.add_argument("--config", required=True)
    p.add_argument("--acceptance-file")
    p.add_argument("--hints-file", help="JSON array of strings injected into staged facts")
    p.add_argument("--no-auto-hints", action="store_true",
                   help="disable automatic evidence-backed environment hints")
    p.add_argument("--no-support-profile", action="store_true",
                   help="do not load SHA-verified support profiles")
    p.add_argument("--no-runtime-profiles", action="store_true",
                   help="strip runtime_profiles from staged briefing")
    p.add_argument("--evidence-dir",
                   default=str(_DEFAULT_EVIDENCE_DIR),
                   help="evidence root used by automatic hint matching")
    p.add_argument("--outdir", default="runs/new-firmware-pipeline")
    p.add_argument("--host", default=None,
                   help="default: infer from the accepted adapter's wait_port/request host")
    p.add_argument("--port", type=int, default=80)
    p.add_argument("--arch", default="mips")
    p.add_argument("--timeout", type=float, default=4.0)
    p.add_argument("--max-payloads", type=int, default=6)
    p.add_argument("--no-auto-endpoint", action="store_true")
    p.add_argument("--no-coverage-feedback", action="store_true",
                   help="skip the post-dynamic coverage-feedback pass")
    p.add_argument("--no-firmagent-assist", action="store_true",
                   help="skip the post-dynamic LLM taint/PoC proposal stage")
    p.add_argument("--firmagent-assist-max-folders", type=int, default=2)
    p.add_argument("--firmagent-assist-max-candidates", type=int, default=2)
    p.add_argument("--no-firmagent-taint", action="store_true",
                   help="only ask for PoC candidates, not the LLM taint analysis")
    p.add_argument("--no-init-runtime-probe", action="store_true",
                   help="disable the Firmwell-style init probe after adapter failures")
    p.add_argument("--init-probe-timeout", type=float, default=None,
                   help="init probe process timeout in seconds "
                        "(default 8.0)")
    p.add_argument("--init-probe-settle", type=float, default=None,
                   help="init probe settle window in seconds "
                        "(default 2.0)")
    p.add_argument("--init-probe-max-commands", type=int, default=None,
                   help="maximum init commands to replay "
                        "(default 8)")
    p.add_argument("--init-probe-wait-timeout", type=float, default=None,
                   help="target wait timeout in seconds "
                        "(default 20.0)")
    p.add_argument("--service-identity-gate", action="store_true",
                   help="block each dynamic request unless the listener matches expected services")
    p.add_argument("--service-identity-record", action="store_true",
                   help="record per-request listener identity without blocking")
    p.add_argument("--capture-log", default=None,
                   help="capture service stdout/stderr to this path on the execution host")
    p.add_argument("--max-rounds", type=int, default=4)
    p.add_argument("--max-calls", type=int, default=8)
    p.add_argument("--max-total-tokens", type=int, default=60000)
    p.add_argument("--repair-max-tokens", type=int, default=3000)
    p.add_argument("--ssh-target", help="e.g. vboxuser@192.168.56.101; enables SSH mode")
    p.add_argument("--ssh-key", help="SSH private key for SSH mode")
    p.add_argument("--ssh-known-hosts")
    p.add_argument("--remote-repo", default="/home/vboxuser/mango-agent",
                   help="checkout path on the VM containing mango.dynamic")
    p.add_argument("--sudo-password-env", default="MANGO_VM_SUDO_PASSWORD",
                   help="env var holding the VM sudo password (never a CLI arg)")
    p.add_argument("--attempt-timeout", type=float, default=240)
    p.add_argument("--dynamic-timeout", type=float, default=300)
    args = p.parse_args(argv)
    acceptance = _read_optional_list(args.acceptance_file, "acceptance-file")
    hints = _read_optional_list(args.hints_file, "hints-file")
    common = dict(
        acceptance=acceptance, hints=hints, host=args.host, port=args.port,
        arch=args.arch, timeout=args.timeout, max_payloads=args.max_payloads,
        auto_endpoint=not args.no_auto_endpoint, max_rounds=args.max_rounds,
        max_calls=args.max_calls, max_total_tokens=args.max_total_tokens,
        repair_max_tokens=args.repair_max_tokens,
        evidence_dir=args.evidence_dir,
        auto_hints_enabled=not args.no_auto_hints,
        use_support_profile=not args.no_support_profile,
        use_runtime_profiles=not args.no_runtime_profiles,
        coverage_feedback=not args.no_coverage_feedback,
        init_runtime_probe=not args.no_init_runtime_probe,
        firmagent_assist=not args.no_firmagent_assist,
        firmagent_assist_max_folders=args.firmagent_assist_max_folders,
        firmagent_assist_max_candidates=args.firmagent_assist_max_candidates,
        firmagent_assist_include_taint=not args.no_firmagent_taint,
        service_identity_gate=args.service_identity_gate,
        service_identity_record=args.service_identity_record,
        capture_log=args.capture_log)
    probe_args = (
        ("init_probe_timeout", "init_probe_timeout", "timeout"),
        ("init_probe_settle", "init_probe_settle", "settle"),
        ("init_probe_max_commands", "init_probe_max_commands", "max_commands"),
        ("init_probe_wait_timeout", "init_probe_wait_timeout", "wait_timeout"),
    )
    for name, keyword, default_key in probe_args:
        value = getattr(args, name)
        if value is None:
            value = run_conditions.INIT_PROBE_DEFAULTS[default_key]
        common[keyword] = value
    if args.ssh_target:
        result = run_ssh_pipeline(
            args.rootfs, args.remote_rootfs or args.rootfs, args.reports,
            args.binary, args.config, outdir=args.outdir,
            ssh_target=args.ssh_target, remote_repo=args.remote_repo,
            sudo_password=os.environ.get(args.sudo_password_env),
            known_hosts=args.ssh_known_hosts,
            ssh_key=args.ssh_key,
            attempt_timeout=args.attempt_timeout,
            dynamic_timeout=args.dynamic_timeout, **common)
    else:
        result = run_local_pipeline(
            args.rootfs, args.reports, args.binary, args.config,
            outdir=args.outdir, **common)
    print("=" * 64)
    print(f"stage: {result.get('stage')}  records: {result.get('record_count')}  "
          f"positive: {result.get('positive_count')}")
    print("note: " + str(result.get("note") or ""))
    print("result: " + str(Path(args.outdir) / "result.json"))
    print("=" * 64)
    return 0 if result.get("stage") == "dynamic_done" else 1


if __name__ == "__main__":
    raise SystemExit(main())

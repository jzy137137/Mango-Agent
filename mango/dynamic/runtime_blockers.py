"""Firmwell-style ``blocked_by`` extraction from an execution result.

This is deterministic evidence extraction, not a success oracle: blockers only
say what the last attempt was waiting for / failing on.
"""
from __future__ import annotations

import json
import re

SCHEMA = "mango-runtime-blockers/1"


def _args_dict(step: dict) -> dict:
    args = step.get("args") or {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except Exception:
            args = {}
    return args if isinstance(args, dict) else {}


def _text_of(result: dict, last: dict) -> str:
    parts = []
    if last.get("error"):
        parts.append(str(last["error"]))
    if last.get("result") is not None:
        parts.append(json.dumps(last.get("result"), ensure_ascii=False))
    if result.get("warnings"):
        parts.append(json.dumps(result.get("warnings"), ensure_ascii=False))
    for t in (result.get("process_tails") or [])[-3:]:
        out = t.get("output") if isinstance(t, dict) else None
        if out:
            parts.append(str(out))
    return "\n".join(parts)


def extract_runtime_blockers(result: dict, *, limit: int = 12) -> list[dict]:
    """Return a compact list of ``{kind, resource, evidence}`` blockers."""
    hist = result.get("history") or []
    last = hist[-1] if hist else {}
    step = last.get("step") or {}
    args = _args_dict(step) if isinstance(step, dict) else {}
    text = _text_of(result, last)
    out: list[dict] = []

    def add(kind: str, resource: str, evidence: str = ""):
        item = {"kind": kind, "resource": str(resource),
                "evidence": str(evidence)[:300]}
        if item not in out and len(out) < limit:
            out.append(item)

    # Firmwell-style process evidence is more trustworthy than guessing from
    # stderr: a zombie, uninterruptible wait or stopped process is directly
    # observed in /proc for this rootfs.  Keep these ahead of generic path
    # matches so they are not crowded out by noisy log parsing.
    runtime = result.get("runtime")
    if isinstance(runtime, dict):
        for item in (runtime.get("blockers") or [])[:6]:
            if not isinstance(item, dict):
                continue
            add(str(item.get("kind") or "process_blocker"),
                str(item.get("resource") or ""),
                str(item.get("evidence") or ""))

    # QEMU picked the wrong-endian/architecture interpreter.
    if ("Invalid ELF image for this architecture" in text
            or ("Invalid ELF image" in text and "qemu-" in text)):
        m = re.search(r"(qemu-[A-Za-z0-9_-]+-static)", text)
        add("qemu_arch_mismatch", m.group(1) if m else "qemu",
            "Invalid ELF image for this architecture")

    # Dynamic loader errors are usually quoted by qemu (e.g.
    # "Could not open '/lib/ld-uClibc.so.0': No such file or directory").
    for m in re.finditer(
            r"['\"](/[^'\"\s:]*ld-[^'\"\s:]+\.so[^'\"\s:]*)['\"]: "
            r"No such file or directory", text):
        add("missing_loader", m.group(1), m.group(0))

    for m in re.finditer(r"Unable to open device \((/dev/mtdblock[^)]*)\)",
                         text):
        add("missing_mtd_device", m.group(1), m.group(0))
    for m in re.finditer(
            r"['\"]?(/dev/mtdblock[^\s:'\"]+)['\"]?: Could not open|"
            r"['\"]?(/dev/mtdblock[^\s:'\"]+)['\"]?: No such file",
            text):
        path = m.group(1) or m.group(2)
        add("missing_mtd_device", path, m.group(0))

    for m in re.finditer(
            r"['\"]?(/dev/nvram)['\"]?: "
            r"(?:No such file|not found|cannot open|Unable to open)",
            text, re.I):
        add("missing_nvram_device", m.group(1), m.group(0))

    if "cfm_socket" in text:
        m = re.search(r"(/[\w./-]*cfm_socket[\w./-]*)", text)
        if m and re.search(r"cfm_socket[^\n]{0,120}"
                           r"(No such file|cannot|fail|refus|connect)",
                           text, re.I):
            add("missing_cfmd_socket", m.group(1), m.group(0))

    for m in re.finditer(
            r"['\"]?(/[A-Za-z0-9_.\-/]+)['\"]?: No such file or directory",
            text):
        add("missing_path", m.group(1), m.group(0))

    for m in re.finditer(r"executable does not exist:\s*([^\s'\"]+)", text):
        add("executable_missing", m.group(1), m.group(0))

    if "port timed out" in text or (isinstance(last.get("result"), dict)
                                    and last["result"].get("error") == "port timed out"):
        host = args.get("host") or "127.0.0.1"
        port = args.get("port")
        add("waiting_port", f"tcp:{host}:{port}", "port timed out")

    if "Address already in use" in text:
        port = args.get("port")
        add("port_in_use", f"port:{port}" if port is not None else "port:unknown",
            "Address already in use")

    if "TimeoutExpired" in text:
        argv = args.get("argv") or []
        resource = str(argv[0]) if argv else "blocking-process"
        add("blocked_process", resource, "TimeoutExpired")

    for m in re.finditer(r"([^\s'\"]+): Not a directory", text):
        add("path_type_conflict", m.group(1), m.group(0))

    if "Permission denied" in text:
        # Prefer an explicit path if one is present.
        m = re.search(r"([/\w.]+): Permission denied", text)
        add("permission_denied", m.group(1) if m else "unknown", "Permission denied")

    if "No space left on device" in text:
        add("no_space", "disk", "No space left on device")

    if not out and (result.get("status") in ("step_failed", "preflight_failed")):
        # Fallback: preserve evidence even when it does not match a known kind.
        detail = (last.get("error") or (result.get("warnings") or [""])[0] or "")
        last_result = last.get("result")
        if not detail and isinstance(last_result, dict):
            detail = str(last_result.get("stderr") or last_result.get("output")
                         or last_result.get("error") or "")
            if not detail and last_result.get("returncode") is not None:
                detail = (f"step failed: returncode="
                          f"{last_result.get('returncode')}")
        if not detail:
            detail = "step failed with no output"
        if detail:
            add("unclassified", step.get("kind") or "unknown", detail)
    return out

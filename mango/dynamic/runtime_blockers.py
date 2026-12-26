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

    for m in re.finditer(r"(/[A-Za-z0-9_.\-/]+): No such file or directory", text):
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
        if detail:
            add("unclassified", step.get("kind") or "unknown", detail)
    return out

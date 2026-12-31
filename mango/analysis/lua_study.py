"""Bind Lua sink candidates to JNAP actions and summarize a Lua static study.

The existing IDA/Study pipeline works on ELF function addresses.  Lua/JNAP
handlers live in ``*.lua`` files and are routed by an action URL, so they need
a separate candidate-binding step.  This module deliberately stays at the
source-candidate level: it links a candidate file/line/function/field/sink to
a JNAP action and records the chain for the probe stage.  It does not claim a
runtime vulnerability; JNAP schema and authentication still need dynamic
validation.
"""
from __future__ import annotations

import re

from mango.dynamic.jnap_endpoints import find_actions_for_name


def _norm(value) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _tail(value) -> str:
    return re.split(r"[.:/]", str(value or "").strip())[-1]


def _candidate_name(candidate: dict) -> str:
    return str(((candidate or {}).get("function") or {}).get("name") or "")


def _matches_target(candidate: dict, mapping: dict) -> bool:
    name = _candidate_name(candidate)
    tail = _norm(_tail(name))
    if not tail:
        return False
    function = str(mapping.get("function") or "")
    action = str(mapping.get("action") or "")
    endpoint = str(mapping.get("endpoint") or "")
    if tail == _norm(_tail(function)):
        return True
    if tail == _norm(_tail(action)) or tail == _norm(_tail(endpoint)):
        return True
    # Models sometimes return verbose function strings such as
    # "stopBlinkingNodeLed of setup.lua"; accept a contained handler name.
    if tail in _norm(function) or tail in _norm(action) or tail in _norm(endpoint):
        return True
    return False


def bind_handlers(candidates, mapping, action_urls=()):
    """Return candidate copies with a best-effort matched ``action_url``."""
    matches = []
    for candidate in candidates or []:
        if not isinstance(candidate, dict) or not _matches_target(candidate, mapping):
            continue
        item = dict(candidate)
        matched = ""
        endpoint = str(mapping.get("endpoint") or "")
        if mapping.get("mode") == "jnap" and endpoint.startswith(("http://", "https://")):
            matched = endpoint
        elif action_urls:
            found = find_actions_for_name(action_urls, _candidate_name(candidate))
            if found:
                matched = found[0]
        item["action_url"] = matched
        matches.append(item)

    def rank(item):
        confidence = item.get("confidence")
        return (0 if confidence == "high" else 1 if confidence == "review" else 2,
                str(item.get("file") or ""), int(item.get("line") or 0))

    return sorted(matches, key=rank)


def summarize(mapping, candidates, action_urls=()):
    """Summarize how a mapped JNAP action binds to Lua sink candidates."""
    handlers = []
    for candidate in bind_handlers(candidates, mapping, action_urls):
        function = candidate.get("function") or {}
        fields = candidate.get("fields") or []
        action_url = candidate.get("action_url") or mapping.get("endpoint") or ""
        chain = []
        if action_url:
            chain.append(f"JNAP action {action_url}")
        for field in fields:
            chain.append(f"input.{field.get('field')} (line {field.get('line')})")
        fmt = candidate.get("format") or {}
        if fmt.get("text"):
            chain.append(f"format: {fmt.get('text')}")
        chain.append(f"{candidate.get('sink')}: {candidate.get('sink_text')}")
        handlers.append({
            "file": candidate.get("file"),
            "line": candidate.get("line"),
            "function": function.get("name"),
            "function_line": function.get("line"),
            "action": action_url,
            "fields": fields,
            "sink": candidate.get("sink"),
            "sink_text": candidate.get("sink_text"),
            "format": fmt or None,
            "confidence": candidate.get("confidence"),
            "chain": chain,
            "status": "lua_static_candidate",
        })
    if handlers:
        decision = "lua_candidate"
        reason = (f"{len(handlers)} Lua candidate(s) bound to "
                  f"{handlers[0].get('action') or mapping.get('endpoint') or 'unknown action'}; "
                  "runtime schema/auth not yet validated")
    else:
        decision = "no_lua_candidate"
        reason = "no Lua sink candidate matched the mapped function/action"
    return {
        "mode": "lua",
        "analysis_status": "lua_static",
        "function": mapping.get("function"),
        "action": mapping.get("endpoint") or mapping.get("action"),
        "decision": decision,
        "reason": reason,
        "chains": len(handlers),
        "dynamic_queue": len(handlers),
        "handlers": handlers,
        "model_requests": 0,
        "model_fallback": False,
        "limitations": [
            "Lua analysis binds source-level sink candidates; it is not full taint/dataflow.",
            "JNAP schema, authentication and runtime reachability require dynamic validation.",
        ],
    }

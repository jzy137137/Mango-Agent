"""Request reachability + response-schema oracle for vulnerability attempts.

The important rule: a request that did not reach the handler, or that was
rejected at an input validator, is NOT a usable ``no_crash`` / negative sample.
"""
from __future__ import annotations

import json
import re

SCHEMA = "mango-request-oracle/1"

INVALID_INPUT_MARKERS = (
    "invalid string member value",
    "_errorinvalidinput",
    "invalid member value",
)

CRASH_SIGNAL_RE = re.compile(r"(?i)(sigsegv|segmentation fault|sigabrt|sigbus|signal\s*-?11|crash)")


def _tri(value):
    if value is None:
        return None
    return bool(value)


def _unpack_reach(reach):
    if not isinstance(reach, dict):
        return {}
    summary = reach.get("summary")
    if isinstance(summary, dict):
        reach = summary
    reached = reach.get("reached")
    if isinstance(reached, dict):
        return {
            "handler_reached": _tri(reached.get("handler")),
            "source_reached": _tri(reached.get("source")),
            "sink_wrapper_reached": _tri(reached.get("sink_wrapper")),
            "source_function_reached": _tri(reached.get("source_function")),
            "sink_function_reached": _tri(reached.get("sink_function")),
            "source_sink_function_reached": _tri(reached.get("source_sink_function")),
        }
    return {
        "handler_reached": _tri(reach.get("handler_reached")),
        "source_reached": _tri(reach.get("source_reached")),
        "sink_wrapper_reached": _tri(reach.get("sink_wrapper_reached")),
        "source_function_reached": _tri(reach.get("source_function_reached")),
        "sink_function_reached": _tri(reach.get("sink_function_reached")),
        "source_sink_function_reached": _tri(reach.get("source_sink_function_reached")),
    }


def _attempt_text(attempt: dict) -> str:
    for key in ("resp", "resp_head", "body", "response", "error", "detail"):
        v = attempt.get(key)
        if v:
            return str(v)
    return ""


def _is_crash(attempt: dict) -> bool:
    if attempt.get("crash") or attempt.get("crashed"):
        return True
    signal = str(attempt.get("signal") or "")
    if signal and CRASH_SIGNAL_RE.search(signal):
        return True
    status = str(attempt.get("status") or "")
    return bool(CRASH_SIGNAL_RE.search(status))


def classify_attempt(attempt: dict | None = None, reach: dict | None = None) -> dict:
    """Classify one request attempt using both reachability and response text."""
    attempt = attempt or {}
    if reach is None:
        reach = attempt.get("reachability") or attempt.get("reach") or {}
    info = _unpack_reach(reach)
    text = _attempt_text(attempt)
    low = text.lower()
    invalid_input = any(marker in low for marker in INVALID_INPUT_MARKERS)
    crash = _is_crash(attempt)
    handler = info.get("handler_reached")
    source = info.get("source_reached")
    sink = info.get("sink_wrapper_reached")

    if invalid_input:
        verdict = "invalid_input"
    elif crash:
        if sink is True:
            verdict = "confirmed_crash"
        elif sink is False:
            verdict = "crash_without_sink"
        else:
            verdict = "crash_unverified"
    elif sink is True:
        verdict = "reached_sink_no_crash"
    elif handler is True:
        verdict = "reached_handler_no_sink"
    elif handler is False:
        verdict = "not_reached"
    else:
        verdict = "unknown"

    return {
        "schema": SCHEMA,
        "verdict": verdict,
        "valid_for_no_crash": verdict == "reached_sink_no_crash",
        "handler_reached": handler,
        "source_reached": source,
        "sink_wrapper_reached": sink,
        "source_function_reached": info.get("source_function_reached"),
        "sink_function_reached": info.get("sink_function_reached"),
        "source_sink_function_reached": info.get("source_sink_function_reached"),
        "http_status": attempt.get("http_status", attempt.get("status")),
        "evidence": text[:300],
    }


def schema_hints(text: str) -> dict | None:
    """Extract request-schema feedback from a server rejection message."""
    t = str(text or "")
    low = t.lower()
    if ("invalid string member value" in low
            or "_errorinvalidinput" in low or "invalid member value" in low):
        return {
            "kind": "type_mismatch",
            "observed_type": "string",
            "suggested_types": ["integer", "number", "boolean", "null", "array", "object"],
            "evidence": t[:300],
        }
    return None


def typed_variants(value) -> list[dict]:
    """Candidate typed values to try when a string member was rejected."""
    items = [
        {"type": "integer", "value": 0},
        {"type": "integer", "value": 1},
        {"type": "integer", "value": -1},
        {"type": "integer", "value": 2147483647},
        {"type": "boolean", "value": True},
        {"type": "boolean", "value": False},
        {"type": "null", "value": None},
        {"type": "array", "value": []},
        {"type": "object", "value": {}},
        {"type": "string", "value": ""},
        {"type": "string", "value": str(value)},
    ]
    seen = set()
    out = []
    for item in items:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out

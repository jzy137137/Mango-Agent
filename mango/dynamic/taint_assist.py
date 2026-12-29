"""LLM context-aware taint + PoC refinement (first slice).

The model gets the same evidence packet as ``dynamic_poc_assist`` (including
propagation, reachability, input_dependency and path_priority).  It returns a
taint judgement plus bounded PoC candidates.  It never changes a verdict.
"""
from __future__ import annotations

import json

from mango.dynamic import dynamic_poc_assist

SCHEMA = "mango-llm-taint-assist/1"
TAINT_VERDICTS = ("tainted", "blocked", "unknown")

SYSTEM_PROMPT = (
    "You are a context-aware taint analyst for firmware HTTP handlers. "
    "Use ONLY the JSON evidence packet: propagation_evidence, guard_excerpt, "
    "sink_api, reachability, input_dependency, path_priority. Decide whether "
    "the source value can reach the sink. invalid_input/not_reached are not "
    "no_crash. firmagent corpus coverage is a reachability proxy, not a taint "
    "proof. Return strict JSON, no Markdown:\n"
    '{"taint":"tainted|blocked|unknown","confidence":0.0,'
    '"reason":"short evidence-based reason","required_fields":["..."],'
    '"candidates":[{"param":"field","value":"string",'
    '"reason":"short","fields":{}}]}\n'
    "Candidates must be bounded concrete inputs for this firmware handler. "
    "Never claim a crash you did not observe."
)


def build_taint_messages(packet: dict) -> list[dict]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(packet, ensure_ascii=False)},
    ]


def parse_taint_reply(raw: str, *, allowed_params, max_candidates: int = 3,
                      max_value_len: int = 4096) -> dict:
    """Validate taint verdict and candidate suggestions from one model reply."""
    data = dynamic_poc_assist._extract_object(raw)
    taint = str(data.get("taint") or "unknown").strip().lower()
    if taint not in TAINT_VERDICTS:
        taint = "unknown"
    try:
        confidence = max(0.0, min(1.0, float(data.get("confidence") or 0.0)))
    except (TypeError, ValueError):
        confidence = 0.0
    required = [str(x) for x in (data.get("required_fields") or []) if x]
    candidates, rejected = dynamic_poc_assist.parse_suggestions(
        json.dumps({"candidates": data.get("candidates") or []}),
        allowed_params, max_candidates=max_candidates,
        max_value_len=max_value_len)
    return {"schema": SCHEMA, "taint": taint, "confidence": round(confidence, 3),
            "reason": str(data.get("reason") or "")[:1000],
            "required_fields": required[:30], "candidates": candidates,
            "rejected": rejected}


def analyze_for_folder(folder, result: dict, report: dict, chat, *,
                       max_candidates: int = 3, max_value_len: int = 4096) -> dict:
    """Ask LLM for taint verdict and bounded PoC candidates for one chain."""
    _messages, packet = dynamic_poc_assist.build_messages(
        folder, result, report, max_candidates=max_candidates,
        max_value_len=max_value_len)
    reply = chat(build_taint_messages(packet), max_tokens=4096)
    parsed = parse_taint_reply(
        reply, allowed_params=packet.get("allowed_params") or [],
        max_candidates=max_candidates, max_value_len=max_value_len)
    parsed["chain_index"] = result.get("chain_index")
    parsed["function"] = result.get("function")
    return parsed

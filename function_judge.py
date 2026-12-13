"""Function-level judge inspired by fwmap's chain -> function aggregation.

Candidate scope is advisory: out-of-scope candidates lose a bonus, they are
never deleted by this module. Guard/bounded/weak/induced evidence is part of
the score, matching the shape of fwmap's M3 rules without copying its code.
"""
from __future__ import annotations

COMMAND = {"doSystemCmd", "system", "popen"}
COPY = {"strcpy", "strcat", "strncpy", "memcpy", "memmove"}
FORMAT = {"sprintf", "snprintf", "sscanf", "printf", "fprintf", "vfprintf"}


def _chain_for(keep, chains):
    index = keep.get("representative_chain")
    if not chains or index is None or index >= len(chains):
        return {}
    return chains[index]


def evaluate(keep, chains, context=None):
    context = context or {}
    if keep.get("decision") != "keep":
        return {"decision": keep.get("decision", "unresolved"),
                "score": 0, "reasons": ["no-kept-chain"]}
    chain = _chain_for(keep, chains)
    sink = str((chain.get("sink") or {}).get("api") or "")
    source = str((chain.get("source") or {}).get("kind") or "")
    features = keep.get("features") or {}
    memory = chain.get("memory_write") or {}

    score, reasons = 0, []
    if sink in COMMAND:
        score += 5
        reasons.append("command-sink")
    elif sink in COPY:
        score += 4
        reasons.append("copy-sink")
    elif sink in FORMAT:
        score += 2
        reasons.append("format-sink")
    else:
        score += 1
        reasons.append("other-sink")

    provenance = features.get("source_provenance")
    if provenance == "external_direct":
        score += 3
        reasons.append("direct-external-source")
    elif provenance == "external_wrapper":
        score += 2
        reasons.append("external-wrapper-source")
    elif provenance == "table_or_wrapper_unresolved":
        score += 1
        reasons.append("unresolved-wrapper-source")
    elif provenance == "config":
        score -= 2
        reasons.append("config-source")

    if features.get("endpoint_mapped") or context.get("candidate_allowed"):
        score += 2
        reasons.append("candidate-bonus")
    if features.get("auth_status") == "unprotected":
        score += 1
        reasons.append("unprotected-handler")
    if features.get("guard_with_via"):
        score += 1
        reasons.append("guard-with-via")
    if int(keep.get("keep_count") or 0) >= 2:
        score += 1
        reasons.append("multiple-kept-chains")
    if chain.get("sink", {}).get("wrapper"):
        score += 1
        reasons.append("induced-sink")
    if source == "external_wrapper_unresolved":
        reasons.append("weak-source")
    if memory.get("bounded"):
        score -= 2
        reasons.append("bounded-copy-demote")

    if score >= 3:
        decision = "keep"
    elif score <= 1:
        decision = "demoted"
    else:
        decision = "unresolved"
    return {"decision": decision, "score": score, "reasons": reasons}

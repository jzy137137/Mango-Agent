"""Function-level keep aggregation and dynamic queue."""
import keep_rules

COMMAND = {"doSystemCmd", "system", "popen"}
COPY = {"strcpy", "strcat", "strncpy"}
FMT = {"sprintf", "sscanf", "printf"}


def _rank(chain):
    sink = str(chain.get("sink", {}).get("api") or "")
    source = str(chain.get("source", {}).get("kind") or "")
    return (0 if sink in COMMAND else 1 if sink in COPY else 2 if sink in FMT else 3,
            0 if source == "external_input_candidate" else 1)


def _source_provenance(chain):
    api = str(chain.get("source", {}).get("api") or "").lower()
    kind = str(chain.get("source", {}).get("kind") or "")
    direct = any(token in api for token in ("websgetvar", "cgiformstring", "http", "recv", "getenv"))
    if kind == "external_input_candidate":
        return "external_direct" if direct else "external_wrapper"
    if kind == "configuration_unverified" or any(token in api for token in ("getvalue", "nvram", "cfm")):
        return "config"
    if api.startswith(("sub_", "fun_")):
        return "table_or_wrapper_unresolved"
    return "unknown"


def _guard_with_via(chain):
    via = str((chain.get("sink") or {}).get("via") or "")
    guard = str(chain.get("guard") or "")
    return bool(via and guard and any(via in line and "strlen" in line
                                      for line in guard.split("\x00")))


def build(chains, reviews, function, address, context=None):
    context = context or {}
    decisions = []
    for index, chain in enumerate(chains):
        kind, reason = keep_rules.classify(chain)
        decisions.append({"chain_index": index, "decision": kind, "reason": reason})
    by_chain = {item["chain_index"]: item["review"] for item in reviews}
    kept = [item for item in decisions if item["decision"] == "keep"]
    demoted = [item for item in decisions if item["decision"] == "demoted"]
    unresolved = [item for item in decisions if item["decision"] == "unresolved"]
    if kept:
        representative = min(kept, key=lambda item: _rank(chains[item["chain_index"]]))["chain_index"]
        decision = "keep"
    elif demoted and len(demoted) == len(decisions):
        representative = min(range(len(chains)), key=lambda index: _rank(chains[index]))
        decision = "demoted"
    else:
        representative = min(range(len(chains)), key=lambda index: _rank(chains[index])) if chains else None
        decision = "unresolved"
    representative_chain = chains[representative] if representative is not None else None
    result = {
        "function": function,
        "address": address,
        "decision": decision,
        "chain_count": len(chains),
        "keep_count": len(kept),
        "demoted_count": len(demoted),
        "unresolved_count": len(unresolved),
        "representative_chain": representative,
        "representative": {
            "source_api": representative_chain.get("source", {}).get("api"),
            "source_kind": representative_chain.get("source", {}).get("kind"),
            "sink": representative_chain.get("sink", {}).get("api"),
            "sink_args": representative_chain.get("sink", {}).get("arguments"),
            "via": representative_chain.get("sink", {}).get("via"),
        } if representative_chain else None,
        "chains": decisions,
        "review_status": by_chain.get(representative, {}).get("status") if representative is not None else None,
        "features": {
            "endpoint_mapped": bool(context.get("endpoints")),
            "endpoint_count": len(context.get("endpoints") or []),
            "entry_xrefs": (
                context.get("entry_xrefs") if isinstance(context.get("entry_xrefs"), int)
                else len(context.get("entry_xrefs") or [])),
            "auth_status": (
                (context.get("auth") or {}).get("evidence", "unknown")
                if isinstance(context.get("auth"), dict) else "unknown"),
            "source_provenance": _source_provenance(representative_chain) if representative_chain else "unknown",
            "guard_with_via": _guard_with_via(representative_chain) if representative_chain else False,
            "guard_present": bool(representative_chain and representative_chain.get("guard")),
        },
    }
    if result["decision"] == "keep" and context.get("handler_only"):
        name = str(function).lower()
        if not name.startswith(("form", "from")) and not result["features"]["endpoint_mapped"]:
            result["decision"] = "filtered"
            result["filter_reason"] = "not-form/from-handler-and-no-endpoint"
        elif result["features"]["source_provenance"] == "config":
            result["decision"] = "filtered"
            result["filter_reason"] = "config-source"
    if result["decision"] == "keep" and context.get("readonly_filter"):
        name = str(function).lower()
        read_only = (name.startswith(("formget", "fromget", "asp"))
                     or (name.startswith("get") and name != "getparentcontrolinfo"))
        if read_only:
            result["decision"] = "filtered"
            result["filter_reason"] = "read-only-getter"
    if result["decision"] == "keep" and context.get("target_allowed") is False:
        result["decision"] = "filtered"
        result["filter_reason"] = "not-in-target-manifest"
    return result


def dynamic_queue(results):
    queue = []
    for result in results:
        if result["decision"] != "keep":
            continue
        queue.append({
            "function": result["function"],
            "address": result["address"],
            "chain_index": result["representative_chain"],
            "source": result["representative"]["source_api"],
            "sink": result["representative"]["sink"],
            "via": result["representative"]["via"],
        })
    return queue


def _priority(result):
    sink = str((result.get("representative") or {}).get("sink") or "")
    source = str((result.get("representative") or {}).get("source_kind") or "")
    return (0 if sink in COMMAND else 1 if sink in COPY else 2 if sink in FMT else 3,
            0 if source == "external_input_candidate" else 1,
            -int(result.get("keep_count", 0)))


def shortlist(results, limit=25):
    kept = [result for result in results if result.get("decision") == "keep"]
    return sorted(kept, key=_priority)[:limit]

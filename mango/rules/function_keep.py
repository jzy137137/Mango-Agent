"""Function-level keep aggregation and dynamic queue."""
from mango.rules import keep_rules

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
    # A chain the model refuted must not count as kept evidence, otherwise the
    # fact layer can never change the function-level decision.
    refuted = {item["chain_index"] for item in decisions
               if by_chain.get(item["chain_index"], {}).get("status") == "contradicted"}
    kept = [item for item in decisions
            if item["decision"] == "keep" and item["chain_index"] not in refuted]
    demoted = [item for item in decisions if item["decision"] == "demoted"]
    unresolved = [item for item in decisions if item["decision"] == "unresolved"]
    review = [item for item in decisions if item["decision"] == "review"]
    if kept:
        representative = min(kept, key=lambda item: _rank(chains[item["chain_index"]]))["chain_index"]
        decision = "keep"
    elif decisions and len(refuted) == len(decisions):
        representative = min(range(len(chains)), key=lambda index: _rank(chains[index]))
        decision = "demoted"
    elif demoted and len(demoted) == len(decisions):
        representative = min(range(len(chains)), key=lambda index: _rank(chains[index]))
        decision = "demoted"
    elif review:
        representative = min(review, key=lambda item: _rank(chains[item["chain_index"]]))["chain_index"]
        decision = "review"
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
        "review_count": len(review),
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
    if result["decision"] == "demoted" and decisions and len(refuted) == len(decisions):
        result["filter_reason"] = "model-contradicted-at-chain-level"
    # Chain-level view: every chain stays in the report with its own verdict,
    # reason and missing evidence. The function decision above is only the
    # aggregate of this view; demoting a chain never deletes it.
    def _view(item):
        index = item["chain_index"]
        chain = chains[index] if isinstance(index, int) and 0 <= index < len(chains) else {}
        source = chain.get("source") or {}
        sink = chain.get("sink") or {}
        review = by_chain.get(index) or {}
        if index in refuted:
            verdict = "refuted"
            reason = str(review.get("reason") or item.get("reason") or "")
        else:
            verdict = item["decision"]
            reason = item.get("reason") or ""
        return {"chain_index": index, "verdict": verdict, "reason": reason,
                "source_api": source.get("api"), "source_kind": source.get("kind"),
                "source_param": source.get("source_param"),
                "sink": sink.get("api"), "sink_args": sink.get("arguments"),
                "argument_index": sink.get("argument_index"), "via": sink.get("via"),
                "review_status": review.get("status"),
                "memory_write": chain.get("memory_write") or {},
                "missing_evidence": list(chain.get("missing_evidence") or [])}
    view = [_view(item) for item in decisions]
    result["chain_view"] = {
        "kept": [item for item in view if item["verdict"] == "keep"],
        "refuted": [item for item in view if item["verdict"] == "refuted"],
        "demoted": [item for item in view if item["verdict"] == "demoted"],
        "unresolved": [item for item in view if item["verdict"] == "unresolved"],
        "review": [item for item in view if item["verdict"] == "review"],
    }
    result["kept_chain_indices"] = [item["chain_index"] for item in result["chain_view"]["kept"]]
    result["retained_chain_indices"] = [item["chain_index"] for item in view]
    # A function is "confirmed" only when at least one kept chain is either a
    # direct sink, a verified induced sink, or a command sink. Kept chains that
    # are only unverified wrapper calls are not enough on their own.
    def _confirms(item):
        index = item["chain_index"]
        chain = chains[index] if isinstance(index, int) and 0 <= index < len(chains) else {}
        sink = chain.get("sink") or {}
        if sink.get("deep_verified"):
            # A two-hop verification is only trusted when the function is a
            # registered handler; helpers reached from a handler stay review.
            return (chain.get("sink_verified") is True
                    and context.get("entry_role") == "handler")
        if sink.get("helper"):
            # A chain found by a cross-function summary only confirms when the
            # inner sink writes into a destination whose size we actually
            # know (or it is a command sink); otherwise the flow is real but
            # the overflow is not established.
            write = chain.get("memory_write") or {}
            destination = write.get("destination") or {}
            capacity = destination.get("capacity_bytes") if isinstance(destination, dict) else None
            return sink.get("api") in COMMAND or bool(capacity)
        if sink.get("api") in COMMAND:
            return True
        if not sink.get("wrapper"):
            return True
        return chain.get("sink_verified") is True
    result["confirmed"] = any(_confirms(item) for item in result["chain_view"]["kept"])
    for item in result["chain_view"]["kept"]:
        item["confirms"] = _confirms(item)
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
        has_out_param_sink = any(
            (chains[index].get("sink") or {}).get("out_param_sink")
            for index in result.get("kept_chain_indices", [])
            if isinstance(index, int) and 0 <= index < len(chains))
        if read_only and not has_out_param_sink:
            result["decision"] = "filtered"
            result["filter_reason"] = "read-only-getter"
    if result["decision"] == "keep" and context.get("target_allowed") is False:
        result["decision"] = "filtered"
        result["filter_reason"] = "not-in-target-manifest"
    return result


def _chain_priority(chain):
    """How worth trying dynamically, and why (higher first)."""
    sink = chain.get("sink") or {}
    source = chain.get("source") or {}
    write = chain.get("memory_write") or {}
    api = str(sink.get("api") or "")
    score, reasons = 0, []
    if api in COMMAND:
        score += 5
        reasons.append("command-sink")
    elif api in COPY:
        score += 4
        reasons.append("copy-sink")
    elif api in FMT:
        score += 2
        reasons.append("format-sink")
    if source.get("source_param"):
        score += 2
        reasons.append("named-request-parameter")
    destination = write.get("destination")
    capacity = (destination.get("capacity_bytes") if isinstance(destination, dict)
                else write.get("capacity"))
    if isinstance(capacity, int) and capacity <= 256:
        score += 2
        reasons.append("small-destination")
    elif isinstance(capacity, int):
        # A concrete stack/global destination is stronger evidence than a
        # sink whose capacity is still unknown, even when the buffer is large.
        score += 1
        reasons.append("bounded-destination")
    if chain.get("numeric_narrowed"):
        score -= 4
        reasons.append("numeric-source")
    if chain.get("bounded_source"):
        score -= 3
        reasons.append("bounded-source")
    if chain.get("taint_killed"):
        score -= 5
        reasons.append("taint-killed")
    if chain.get("sink_verified") is False:
        score -= 3
        reasons.append("induced-sink-unverified")
    if chain.get("guard"):
        score -= 1
    return score, reasons


def dynamic_queue(results, chains=None, limit=2, include_review=False,
                  include_filtered=False):
    """Chain-level dynamic queue: a few best chains per kept function.

    A function-level keep alone cannot be turned into a PoC; the queue carries
    the concrete chain index, source parameter, sink arguments and why it was
    ranked there. ``limit`` bounds how many chains per function are queued.
    """
    queue = []
    limit = max(1, int(limit or 1))
    allowed = ["keep"]
    if include_review:
        allowed.append("review")
    if include_filtered:
        allowed.append("filtered")
    for result in results:
        if result.get("decision") not in allowed:
            continue
        ranked = []
        if chains:
            for item in result.get("chains") or []:
                if item.get("decision") != "keep":
                    continue
                index = item.get("chain_index")
                if not isinstance(index, int) or not 0 <= index < len(chains):
                    continue
                score, reasons = _chain_priority(chains[index])
                ranked.append((score, reasons, index, chains[index]))
            ranked.sort(key=lambda item: (-item[0], item[2]))
        if not ranked:
            representative = result.get("representative") or {}
            queue.append({
                "function": result["function"], "address": result["address"],
                "chain_index": result["representative_chain"],
                "source": representative.get("source_api"), "source_param": None,
                "sink": representative.get("sink"), "sink_args": representative.get("sink_args"),
                "argument_index": None, "via": representative.get("via"),
                "priority": 0, "reasons": [],
            })
            continue
        seen = set()
        for score, reasons, index, chain in ranked:
            sink = chain.get("sink") or {}
            source = chain.get("source") or {}
            write = chain.get("memory_write") or {}
            destination = write.get("destination")
            if isinstance(destination, dict):
                destination_name = destination.get("name")
                capacity = destination.get("capacity_bytes")
            else:
                destination_name = None
                capacity = write.get("capacity")
            # The same API/parameter can reach several distinct sinks in one
            # function.  DIR-825 set_basic_api has both a WEP helper copy into
            # a global and a direct 1024-byte stack copy; merging them by
            # (api, param, argument) silently drops the bounded stack chain.
            key = (sink.get("api"), source.get("source_param"),
                   sink.get("argument_index"), destination_name, capacity)
            if key in seen:
                continue
            seen.add(key)
            queue.append({
                "function": result["function"], "address": result["address"],
                "chain_index": index,
                "source": source.get("api"), "source_param": source.get("source_param"),
                "sink": sink.get("api"), "sink_args": sink.get("arguments"),
                "argument_index": sink.get("argument_index"), "via": sink.get("via"),
                "priority": score, "reasons": reasons,
            })
            if len(seen) >= limit:
                break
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

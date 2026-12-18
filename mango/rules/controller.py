"""Controller: turn model facts + SOP into a final status."""


def finalize(base_status, chain, facts, ledger, sop, weak_policy=False):
    values = {name: item.get("value") for name, item in (facts or {}).items()}
    status = base_status
    reason = ""
    if status == "supported" and sop and not sop.get("ready", True):
        status = "weak"
        reason = "SOP not ready: " + ", ".join(sop.get("missing", []))
    elif status == "insufficient_evidence" and weak_policy and chain:
        status = "weak"
        reason = "candidate exists but evidence is incomplete"
    ledger.add_fact("_final_status", status, missing=(sop or {}).get("missing", []))
    return {"status": status, "reason": reason,
            "facts": facts, "sop": sop, "ledger": ledger.to_dict()}

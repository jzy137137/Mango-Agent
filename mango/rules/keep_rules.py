"""Independent keep rules for Study chains.

Borrows fwmap's evidence order, but operates on Study fields and does not read
fwmap keep labels at inference.
"""
from mango.rules import rule_gate

DANGEROUS = {"doSystemCmd", "system", "popen", "strcpy", "strcat", "strncpy",
             "sprintf", "sscanf", "printf", "fprintf", "vfprintf", "memcpy"}


def classify(chain):
    kind, reason = rule_gate.classify(chain)
    sink = str(chain.get("sink", {}).get("api") or "")
    if kind == "review":
        return "review", reason
    if kind == "demoted":
        # An unknown source is not the same as a refuted one: on a firmware we
        # do not recognise yet the right move is to keep the chain for manual
        # review rather than silently demote it. fwmap's model does the same
        # (induced source is weak evidence, not a rejection).
        if reason == "unresolved-source":
            return "review", reason
        return "demoted", reason
    if sink not in DANGEROUS:
        m3 = chain.get("m3") or {}
        if not m3.get("induced_sink") and not (chain.get("sink") or {}).get("out_param_sink"):
            return "unresolved", "sink-not-in-keep-set"
    if not chain.get("source", {}).get("api"):
        return "unresolved", "source-missing"
    return "keep", ""

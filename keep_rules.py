"""Independent keep rules for Study chains.

Borrows fwmap's evidence order, but operates on Study fields and does not read
fwmap keep labels at inference.
"""
import rule_gate

DANGEROUS = {"doSystemCmd", "system", "popen", "strcpy", "strcat", "strncpy",
             "sprintf", "sscanf", "printf", "fprintf", "vfprintf", "memcpy"}


def classify(chain):
    kind, reason = rule_gate.classify(chain)
    sink = str(chain.get("sink", {}).get("api") or "")
    if kind == "demoted":
        return "demoted", reason
    if sink not in DANGEROUS:
        m3 = chain.get("m3") or {}
        if not m3.get("induced_sink"):
            return "unresolved", "sink-not-in-keep-set"
    if not chain.get("source", {}).get("api"):
        return "unresolved", "source-missing"
    return "keep", ""

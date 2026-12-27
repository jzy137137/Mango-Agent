"""Evidence ledger for one candidate chain."""
import hashlib
import json


class Ledger:
    def __init__(self, chain):
        self.chain = chain
        self.candidate = {
            "function": chain.get("sink", {}).get("function"),
            "address": chain.get("sink", {}).get("function_address"),
            "source": chain.get("source", {}).get("api"),
            "sink": chain.get("sink", {}).get("api"),
            "path": [step.get("function") for step in chain.get("propagation", [])],
        }
        self.evidence = []
        self.facts = {}
        self.missing = []
        self.tools = []

    def add_tool(self, tool, args, result, evidence_id=None):
        payload = {"tool": tool, "args": args, "evidence_id": evidence_id,
                   "result": result if isinstance(result, (str, int, float, bool, list, dict)) else str(result)}
        digest = hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                           default=str).encode("utf-8")).hexdigest()[:12]
        self.tools.append({"tool": tool, "args": args, "evidence_id": evidence_id, "hash": digest})
        if evidence_id:
            self.evidence.append({"id": evidence_id, **payload})

    def add_fact(self, name, value, citations=None, missing=None):
        self.facts[name] = {"value": value, "citations": citations or [],
                            "missing": missing or []}
        for item in missing or []:
            if item not in self.missing:
                self.missing.append(item)

    def to_dict(self):
        return {"candidate": self.candidate, "evidence": self.evidence,
                "facts": self.facts, "missing": self.missing, "tools": self.tools}

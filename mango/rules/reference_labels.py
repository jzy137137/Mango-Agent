"""Attach fwmap chain labels (verdict/weak/reason/missing_evidence) to Study chains."""
import json
from pathlib import Path


def _address(value):
    try:
        return f"0x{int(str(value), 16):x}"
    except (TypeError, ValueError):
        return ""


def _api(value):
    text = str(value or "").lower().replace("_", "")
    if text.startswith("sub"):
        text = text[3:]
    if text.startswith("fun"):
        text = text[3:]
    return text.lstrip("0")


def _category(api):
    api = str(api or "").lower()
    if api in {"dosystemcmd", "system", "popen", "execve"}:
        return "ci"
    if api in {"sprintf", "printf", "fprintf", "vsprintf", "snprintf"}:
        return "fmt"
    if api in {"strcpy", "strncpy", "sscanf", "memcpy", "strcat"}:
        return "bof"
    return ""


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    rows = []
    for chain in data.get("chains", []):
        rows.append({
            "address": _address(chain.get("address")),
            "function": chain.get("function"),
            "source_api": chain.get("source_api"),
            "sink": chain.get("sink"),
            "sink_category": chain.get("sink_category", ""),
            "verdict": chain.get("verdict", "unknown"),
            "weak": chain.get("weak"),
            "reason": chain.get("reason", ""),
            "confidence": chain.get("confidence", "low"),
            "missing_evidence": chain.get("missing_evidence", []),
        })
    return rows


def for_chain(labels, chain):
    address = _address(chain.get("sink", {}).get("function_address"))
    sink = str(chain.get("sink", {}).get("api") or "").lower()
    source = _api(chain.get("source", {}).get("api"))
    candidates = [row for row in labels if row["address"] == address and str(row["sink"]).lower() == sink]
    if not candidates:
        return None
    for row in candidates:
        if _api(row["source_api"]) == source:
            return row
    if candidates:
        return candidates[0]
    category = _category(sink)
    if category:
        related = [row for row in labels
                   if row["address"] == address and str(row.get("sink_category", "")).lower() == category]
        if len(related) == 1:
            return related[0]
    return None

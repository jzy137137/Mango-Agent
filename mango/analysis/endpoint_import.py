"""Import fwmap M2 endpoint mappings into Study's endpoint context."""
import json
from pathlib import Path


def _address(value):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return hex(int(text, 16)).lower()
    except ValueError:
        return None


def load(path, handler_address=None):
    """Return Study-compatible mappings from fwmap m2.json.

    fwmap endpoint shape:
      {"uri": "...", "handler": "0x...", "handler_name": "...",
       "confidence": "medium", "strategy": "registration", "refs": [...]}
    """
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    wanted = _address(handler_address)
    result = []
    for endpoint in data.get("endpoints", []):
        address = _address(endpoint.get("handler"))
        if wanted and address != wanted:
            continue
        mapping = {
            "endpoint": endpoint.get("uri", ""),
            "handler": endpoint.get("handler_name", ""),
            "handler_address": address,
            "method": "fwmap-" + str(endpoint.get("strategy", "m2")),
            "mapping_status": "found" if address else "candidate",
            "confidence": endpoint.get("confidence", "low"),
            "access_conditions_status": "unverified",
            "evidence": {"source": "fwmap-m2", "refs": endpoint.get("refs", [])},
            "gaps": [] if address else ["fwmap 未解析到 handler"],
        }
        if endpoint.get("action"):
            mapping["action"] = endpoint["action"]
        result.append(mapping)
    return result

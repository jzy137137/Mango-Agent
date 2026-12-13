"""Candidate scope from endpoint/handler evidence.

The scope is advisory: it filters out functions that no imported route or
handler map can reach. It does not decide vulnerability.
"""
from __future__ import annotations

import json
from pathlib import Path


def _address(value):
    try:
        return f"0x{int(str(value), 16):x}"
    except (TypeError, ValueError):
        return ""


def load(path):
    if not path:
        return None
    file = Path(path)
    if not file.is_file():
        return None
    data = json.loads(file.read_text(encoding="utf-8-sig"))
    rows = data.get("endpoints") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        return None
    addresses, names, routes = set(), set(), {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        address = _address(row.get("handler"))
        name = str(row.get("handler_name") or row.get("function") or "").strip()
        route = str(row.get("uri") or row.get("endpoint") or "").strip()
        if address:
            addresses.add(address)
            if route:
                routes.setdefault(address, []).append(route)
        if name:
            names.add(name.lower())
    return {"path": str(file), "addresses": addresses, "names": names,
            "routes": routes, "total": len(rows)}


def allows(scope, address, function):
    if not scope:
        return True
    if _address(address) in scope["addresses"]:
        return True
    return str(function or "").lower() in scope["names"]

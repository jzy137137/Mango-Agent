"""M2 route inventory and handler mapping evidence.

A route string xref is not a handler registration. Only a registration call
(websFormDefine/websUrlHandlerDefine) may produce mapping_status=found.
"""
from __future__ import annotations

import re

PREFIXES = ("/goform/", "/cgi-bin/", "/cgi/")


def collect_routes(ida, prefixes=PREFIXES):
    routes, seen = [], set()
    for prefix in prefixes:
        try:
            data = ida.execute("strings", {"query": prefix})
        except Exception:
            continue
        for item in data.get("data", []) if isinstance(data, dict) else []:
            route = item.get("string", "")
            if not route or route in seen:
                continue
            seen.add(route)
            routes.append({"route": route, "string_address": item.get("address")})
    return routes


def map_route(ida, route):
    try:
        refs = ida.execute("xrefs", {"address": route["string_address"]})
    except Exception as exc:
        return {**route, "mapping_status": "unresolved", "error": str(exc)}
    functions = []
    for ref in refs if isinstance(refs, list) else []:
        function = ref.get("function") or {}
        name = function.get("name") or ""
        if name and name not in functions:
            functions.append(name)
    status = "xref_only"
    handler = None
    if any("formdefine" in name.lower() or "websformdefine" in name.lower() for name in functions):
        status = "candidate_registration"
    return {**route, "mapping_status": status, "xref_functions": functions,
            "handler": handler,
            "gaps": [] if status == "found" else ["registration_call_not_observed"]}


def build(ida):
    routes = collect_routes(ida)
    return {"schema": "m2-routes/1", "routes": routes,
            "mapped": 0, "total": len(routes)}

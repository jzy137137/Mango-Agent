"""Data-driven dynamic trigger recipes learned from firmware tests.

A recipe is *probe knowledge*, not proof: it says how to turn a static
handler/source-param hint into an executable request and what evidence to
look for.  Firmware-specific names and payloads live in ``data/*.json``; this
module only loads, validates and looks them up, so a new firmware can reuse
the same mechanism by adding another recipe file.
"""
from __future__ import annotations

import json
import re
import sys
from fnmatch import fnmatchcase
from pathlib import Path

DEFAULT_DIR = (Path(__file__).resolve().parents[2] / "data"
               / "dynamic-trigger-recipes")


def load_recipes(path=None):
    """Load recipes from one file or from the unified recipe directory."""
    if path:
        documents = [json.loads(Path(path).read_text(encoding="utf-8"))]
    else:
        documents = [json.loads(item.read_text(encoding="utf-8"))
                     for item in sorted(DEFAULT_DIR.glob("*.json"))]
    return [recipe for document in documents
            for recipe in (document.get("recipes") or [])]


def validate_recipes(recipes):
    """Return basic schema issues. Does not verify target reachability."""
    issues = []
    seen = set()
    for index, recipe in enumerate(recipes or []):
        where = f"recipes[{index}]"
        if not isinstance(recipe, dict):
            issues.append(f"{where} is not an object")
            continue
        rid = str(recipe.get("id") or "")
        if not rid:
            issues.append(f"{where}.id is required")
        elif rid in seen:
            issues.append(f"{where}.id duplicates {rid}")
        seen.add(rid)
        cves = recipe.get("cves")
        if not isinstance(cves, list):
            issues.append(f"{where}.cves must be a list (may be empty for unreviewed candidates)")
        if not isinstance(recipe.get("match"), dict) or not recipe["match"].get("handler"):
            issues.append(f"{where}.match.handler is required")
        request = recipe.get("request")
        if not isinstance(request, dict) or not request.get("method"):
            issues.append(f"{where}.request.method is required")
        if not isinstance(request, dict) or not (request.get("target") or request.get("headers")):
            issues.append(f"{where}.request target/headers is required")
        evidence = recipe.get("evidence")
        if not isinstance(evidence, dict) or not evidence.get("type"):
            issues.append(f"{where}.evidence.type is required")
    return issues


def recipes_for_handler(recipes, handler):
    """Return recipes whose match.handler equals the given handler name."""
    wanted = str(handler or "").strip().lower()
    return [recipe for recipe in (recipes or [])
            if wanted and str((recipe.get("match") or {}).get("handler") or "").lower() == wanted]


def recipes_for_param(recipes, source_param):
    """Case-insensitive lookup by source parameter across all recipes."""
    wanted = str(source_param or "").strip().lower()
    return [recipe for recipe in (recipes or [])
            if wanted and str((recipe.get("match") or {}).get("source_param") or "").lower() == wanted]


def _chain_matches(recipe, item):
    expected = (recipe.get("match") or {}).get("chain_index")
    if expected is None:
        return True
    actual = item.get("chain_index")
    return actual is not None and str(expected) == str(actual)


def source_param_matches(recipe, source_param):
    """Match a recipe's source_param, allowing a simple ``*`` glob."""
    pattern = str((recipe.get("match") or {}).get("source_param") or "").strip()
    actual = str(source_param or "").strip()
    if not pattern or not actual:
        return False
    return fnmatchcase(actual.lower(), pattern.lower())


def recipes_for_queue_item(recipes, item, *, require_source=False):
    """Return recipes matching one dynamic_queue item's handler/chain/source.

    Hints may fall back to handler-only matches (require_source=False), but
    executable selection must require the source parameter to match.
    """
    matches = [recipe for recipe in recipes_for_handler(recipes, item.get("function"))
               if _chain_matches(recipe, item)]
    if require_source:
        return [recipe for recipe in matches
                if source_param_matches(recipe, item.get("source_param"))]
    exact = [recipe for recipe in matches
             if source_param_matches(recipe, item.get("source_param"))]
    return exact or matches


def select_recipe_for_queue(recipes, item):
    """Pick one executable recipe by exact handler/source/chain match.

    A recipe is executable when its request block has ``executable: true`` and
    a simple absolute target.  Other recipes remain planning hints only.
    """
    handler_matches = [recipe for recipe in recipes_for_handler(recipes, item.get("function"))
                       if _chain_matches(recipe, item)]
    exact_source = [recipe for recipe in handler_matches
                    if source_param_matches(recipe, item.get("source_param"))]
    # A single handler recipe may describe a trigger whose concrete source
    # parameter was inferred later in manual trigger work (for example the
    # SOAP/GENA Study queue says REQUEST_URI while the actual trigger is
    # service/SOAPAction).  Only use that fallback when the handler+chain
    # pair leaves exactly one executable recipe.
    matches = exact_source or (handler_matches if len(handler_matches) == 1 else [])
    for recipe in matches:
        request = recipe.get("request") or {}
        target = str(request.get("target") or "")
        raw = request.get("raw_http") is True
        raw_udp = request.get("raw_udp") is True
        raw_lua = request.get("raw_lua") is True
        raw_dhmapi = (request.get("raw_dhmapi") is True
                      and bool(request.get("dhmapi_action")))
        target_ok = (raw_lua and target) or (raw_udp and target) or (
            target.startswith("/")
                and "\n" not in target and "\r" not in target
                and (raw or ("{{" not in target and "<" not in target)))
        target_ok = target_ok or raw_dhmapi
        if request.get("executable") is True and target_ok:
            return recipe
    return None


_PAYLOAD_HOLE = re.compile(r"<\s*(\d+)\s*x\s*['\"]?([A-Za-z])['\"]?\s*>")


def expand_payload_placeholders(text):
    """Expand evidence shorthand such as ``<600x A>`` into its concrete value."""
    return _PAYLOAD_HOLE.sub(lambda m: m.group(2) * int(m.group(1)), str(text or ""))


def raw_http_requests(recipe, item, *, host, port):
    """Build the exact HTTP request recorded in a ``raw_http`` recipe.

    These are recipe-level replay/trigger requests, not a substitute for a
    request-shape builder that synthesizes arbitrary command payloads.  The
    caller still decides whether the observed result is a trigger.
    """
    spec = recipe.get("request") or {}
    if not spec.get("raw_http") or not spec.get("executable"):
        return []
    function = str(item.get("function") or "")
    target = expand_payload_placeholders(spec.get("target") or "")
    if not target.startswith("/"):
        return []
    method = str(spec.get("method") or "GET").upper()
    body = expand_payload_placeholders(spec.get("body") or "")
    headers = {str(k): expand_payload_placeholders(v)
               for k, v in (spec.get("headers") or {}).items()
               if str(k).lower() not in {"host", "content-length"}}
    req_port = int(spec.get("port") or port)
    headers["Host"] = f"{host}:{req_port}"
    headers["Content-Length"] = str(len(body.encode("utf-8")))
    headers.setdefault("Connection", "close")
    source_param = str(item.get("source_param") or "")
    return [{
        "function": function,
        "sink": str(item.get("sink") or ""),
        "sink_category": "",
        "param": source_param or "raw_http",
        "value": body or target,
        "path": target, "method": method, "host": host, "port": req_port,
        "headers": headers, "body": body, "channel": "raw_http",
        "desc": f"recipe raw HTTP: {recipe.get('id')}",
    }]


def raw_udp_requests(recipe, item):
    """Build an exact UDP request for a recorded M-SEARCH recipe."""
    spec = recipe.get("request") or {}
    if not spec.get("raw_udp") or not spec.get("executable"):
        return []
    target = str(spec.get("target") or "")
    if ":" not in target:
        return []
    host, port_text = target.rsplit(":", 1)
    try:
        port = int(port_text)
    except ValueError:
        return []
    method = str(spec.get("method") or "M-SEARCH")
    headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
    lines = [f"{method} * HTTP/1.1"]
    lines.extend(f"{key}: {value}" for key, value in headers.items())
    payload = "\r\n".join(lines) + "\r\n\r\n"
    return [{
        "function": str(item.get("function") or ""),
        "sink": str(item.get("sink") or ""),
        "sink_category": "",
        "param": str(item.get("source_param") or "ST"),
        "value": headers.get("ST", ""),
        "path": f"udp://{host}:{port}", "method": method,
        "host": host, "port": port, "headers": headers, "body": "",
        "channel": "udp", "protocol": "udp", "udp_payload": payload,
        "desc": f"recipe raw UDP: {recipe.get('id')}",
    }]


def raw_lua_requests(recipe, item):
    """Describe a recipe-level Lua function call for the local Lua harness."""
    spec = recipe.get("request") or {}
    if not spec.get("raw_lua") or not spec.get("executable"):
        return []
    return [{
        "function": str(item.get("function") or ""),
        "sink": str(item.get("sink") or ""),
        "sink_category": "",
        "param": str(item.get("source_param") or "delayTimer"),
        "value": str(spec.get("default_value") or ""),
        "path": f"lua:///{recipe.get('id')}", "method": "lua_call",
        "host": "", "port": 0, "headers": {}, "body": "",
        "channel": "lua", "protocol": "lua",
        "desc": f"recipe Lua call: {recipe.get('id')}",
    }]


def raw_dhmapi_requests(recipe, item, *, host, port):
    """Describe a protected M60 DHMAPI action for the auto loop."""
    spec = recipe.get("request") or {}
    action = str(spec.get("dhmapi_action") or "")
    if not spec.get("raw_dhmapi") or not spec.get("executable") or not action:
        return []
    body = str(spec.get("dhmapi_body") or f"<{action}></{action}>")
    return [{
        "function": str(item.get("function") or ""),
        "sink": str(item.get("sink") or ""),
        "sink_category": "",
        "param": "dhmapi_action",
        "value": action,
        "path": "/DHMAPI/", "method": "POST",
        "host": host, "port": int(spec.get("port") or port),
        "headers": {"API-ACTION": action,
                    "Content-Type": "text/xml; charset=UTF-8"},
        "body": body, "channel": "dhmapi", "protocol": "dhmapi",
        "dhmapi_action": action, "dhmapi_body": body,
        "desc": f"recipe DHMAPI: {recipe.get('id')} action={action}",
    }]


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    recipes = load_recipes()
    issues = validate_recipes(recipes)
    if issues:
        print(json.dumps({"valid": False, "issues": issues}, ensure_ascii=False, indent=2))
        return 1
    if args:
        matches = recipes_for_handler(recipes, args[0])
    else:
        matches = recipes
    print(json.dumps({"valid": True, "count": len(matches),
                      "recipes": [{"id": item["id"], "handler": item["match"]["handler"],
                                   "source_param": item["match"].get("source_param"),
                                   "transport": item.get("transport"),
                                   "cves": item.get("cves")}
                                  for item in matches]},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

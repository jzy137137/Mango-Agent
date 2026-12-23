"""Data-driven dynamic trigger recipes learned from firmware tests.

A recipe is *probe knowledge*, not proof: it says how to turn a static
handler/source-param hint into an executable request and what evidence to
look for.  Firmware-specific names and payloads live in ``data/*.json``; this
module only loads, validates and looks them up, so a new firmware can reuse
the same mechanism by adding another recipe file.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

DEFAULT_PATH = (Path(__file__).resolve().parents[2] / "data"
                / "dlink-dir816l-2.06-dynamic-trigger-recipes.json")


def load_recipes(path=None):
    path = Path(path) if path else DEFAULT_PATH
    document = json.loads(path.read_text(encoding="utf-8"))
    return list(document.get("recipes") or [])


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
        if not recipe.get("cves"):
            issues.append(f"{where}.cves is required")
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

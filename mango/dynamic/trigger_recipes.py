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
    matches = recipes_for_queue_item(recipes, item, require_source=True)
    for recipe in matches:
        request = recipe.get("request") or {}
        target = str(request.get("target") or "")
        if (request.get("executable") is True and target.startswith("/")
                and "\n" not in target and "\r" not in target
                and "{{" not in target and "<" not in target):
            return recipe
    return None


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

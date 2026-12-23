"""Small prompt/context compression helpers for the cloud Agent.

These helpers are deliberately loss-light: they keep tool names, parameters and
evidence ids intact, and only shorten free-text descriptions / configure the
per-evidence rendering cap. They never mutate the state or the full evidence
ledger (the ledger keeps the original payload; only the prompt is compressed).
"""
from __future__ import annotations


def compact_plugins(descriptions, allowlist=None, *, desc_chars=160, max_plugins=20):
    """Filter/inline plugin descriptions to a compact prompt representation.

    Output shape:
      [{'plugin': <id>, 'tools': [{'name', 'description', 'parameters'}]}]
    """
    allowed = set(allowlist or [])
    out = []
    for description in (descriptions or [])[:max_plugins]:
        tools = []
        for item in description.get('tools') or []:
            if isinstance(item, str):
                name = item
                if allowed and name not in allowed:
                    continue
                tools.append({'name': name, 'description': '', 'parameters': None})
                continue
            if not isinstance(item, dict):
                continue
            name = item.get('name')
            if allowed and name not in allowed:
                continue
            tools.append({
                'name': name,
                'description': str(item.get('description') or '')[:desc_chars],
                'parameters': item.get('parameters'),
            })
        if tools:
            out.append({'plugin': description.get('name'), 'tools': tools})
    return out


def compact_plugin_chars(full_descriptions, allowlist=None, *, desc_chars=160, max_plugins=20):
    """Convenience size estimate: JSON chars of compacted descriptions."""
    import json
    return len(json.dumps(compact_plugins(full_descriptions, allowlist,
                                          desc_chars=desc_chars,
                                          max_plugins=max_plugins), ensure_ascii=False))


def evidence_item_cap(config=None, default=9000):
    """Per-evidence prompt rendering cap; explicit config can lower (not widen)."""
    config = config or {}
    value = config.get('evidence_item_cap_chars', default)
    if type(value) is not int or value < 300:
        return default
    return min(value, default)

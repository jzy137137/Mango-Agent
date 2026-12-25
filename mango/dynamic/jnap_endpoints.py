"""Static JNAP action-URL discovery from unpacked Lua assets.

Linksys JNAP server modules register handlers in a table such as:

    ['http://linksys.com/jnap/nodes/setup/StopBlinkingNodeLed'] = StopBlinkingNodeLed,

This helper recovers those action URLs from source, then matches by a normalized
handler name supplied by a Lua static candidate.  It is deliberately source
only (no HTTP), so results are candidates until probed dynamically.
"""
from __future__ import annotations

import re
from pathlib import Path


ACTION_URL_RE = re.compile(
    r"https?://(?:[A-Za-z0-9-]+\.)*linksys\.com/jnap/[A-Za-z0-9_./-]+",
    re.I,
)


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def discover_action_urls(rootfs) -> list[str]:
    """Return all JNAP action URLs found in Lua sources under ``rootfs``."""
    root = Path(rootfs)
    found = set()
    for path in root.rglob("*.lua"):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        found.update(match.rstrip("/").rstrip(".,") for match in
                     ACTION_URL_RE.findall(text))
    return sorted(found)


def find_actions_for_name(urls, name: str) -> list[str]:
    """Match a Lua static candidate's function name to JNAP action URLs.

    ``_M.stopBlinkingNodeLed`` matches ``.../StopBlinkingNodeLed`` by comparing
    only the final URL segment after stripping non-alphanumeric chars and case.
    """
    # Lua static candidates carry names like ``_M.stopBlinkingNodeLed`` or
    # ``setup.stopBlinkingNodeLed``; the JNAP segment contains only the
    # function name.
    wanted = _norm(re.split(r"[.:/]", name)[-1])
    if not wanted:
        return []
    matched = []
    for url in urls:
        last = url.rstrip("/").rsplit("/", 1)[-1]
        if _norm(last) == wanted:
            matched.append(url)
    return sorted(set(matched))

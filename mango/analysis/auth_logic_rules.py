"""High-precision reviewed checks for authentication logic flaws.

These are deliberately separate from source->sink taint rules.  A hit is a
review candidate (for example CVE-2026-7554's HMAC prefix comparison), not a
keep verdict for a Study chain.
"""
from __future__ import annotations

import re

_STRLEN_ASSIGN = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?strlen\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;"
)
_STRNCMP3 = re.compile(
    r"\bstrncmp\s*\(\s*([^,]+)\s*,\s*([^,]+)\s*,\s*([A-Za-z_]\w*)\s*\)"
)


def _line_at(code: str, position: int) -> str:
    start = code.rfind("\n", 0, position) + 1
    end = code.find("\n", position)
    return code[start:end if end >= 0 else len(code)].strip()[:240]


def find_attacker_controlled_hmac_prefix_compare(code: str) -> dict | None:
    """Find an HMAC check whose strncmp length comes from supplied data.

    CVE-2026-7554's sub_3F750 computes ``v25 = strlen(v28)`` from the
    attacker-supplied API-AUTH prefix and then calls
    ``strncmp(v29, v28, v25)``.  The same shape is returned as a review
    finding; the function never raises a vulnerability verdict by itself.
    """
    if not code or "hmac" not in code.lower():
        return None
    lengths: dict[str, tuple[str, int]] = {}
    for match in _STRLEN_ASSIGN.finditer(code):
        lengths[match.group(1)] = (match.group(2), match.start())
    for match in _STRNCMP3.finditer(code):
        length_var = match.group(3)
        source = lengths.get(length_var)
        if source is None:
            continue
        length_operand, length_at = source
        return {
            "rule": "attacker_controlled_hmac_prefix_compare",
            "length_var": length_var,
            "length_operand": length_operand,
            "length_line": _line_at(code, length_at),
            "compare_line": _line_at(code, match.start()),
            "match_span": [match.start(), match.end()],
        }
    return None

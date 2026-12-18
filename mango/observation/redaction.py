"""Line-oriented redaction for shareable dynamic evidence.

The per-run probe is not a real credential, but it must not be mistaken for
one in a report.  Known sensitive field values are also hidden unless they
already use a recognized masked form (``***``, ``[redacted]`` and so on).
"""
from __future__ import annotations

import re

SENSITIVE_NAME = (
    r"(?:[A-Za-z_]\w*(?:password|passwd|passphrase|_pass|psk|secret"
    r"|token|_key)|"
    r"\b(?:password|passwd|passphrase|psk|secret|token|pwd|pass|key)\b)"
)
MASK_WORDS = (
    "redacted", "redact", "masked", "hidden", "removed", "filtered",
    "suppressed", "omitted", "not shown",
)

_FIELD = (
    r'(?:"(?:' + SENSITIVE_NAME + r')"|'
    r"'(?:" + SENSITIVE_NAME + r")'|" + SENSITIVE_NAME + r")"
)
_VALUE = re.compile(
    r"(?i)(" + _FIELD + r")\s*([=:])\s*(\"[^\"]*\"|'[^']*'|\S+)")
_PROBE_TOKEN = re.compile(r"MANGO-[0-9A-Fa-f]{12}\b")


def _masked(value: str) -> bool:
    value = value.strip().strip("\"'")
    if len(value) >= 3 and set(value) <= set("*#xX.-"):
        return True
    low = value.lower()
    if low in MASK_WORDS:
        return True
    if re.fullmatch(r"[\[\(<{].*[\]\)>}]", value):
        inner = low[1:-1]
        return any(word in inner for word in MASK_WORDS)
    return False


def line(text: str, probe: str = "") -> str:
    """Redact one log line; line count and line order are preserved."""
    out = _PROBE_TOKEN.sub("〈本次观察标记值〉", str(text))
    if probe:
        out = out.replace(probe, "〈本次观察标记值〉")

    def replace(match):
        value = match.group(3)
        bare = value.strip("\"'")
        if bare.startswith("〈") or _masked(value):
            return match.group(0)
        return (f"{match.group(1)}{match.group(2)}"
                f"〈值已隐去，{len(bare)} 字符〉")

    return _VALUE.sub(replace, out)

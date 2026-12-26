"""FirmCure A.P.I-inspired structured context synthesis (small first slice).

Deterministic classification only: it does NOT replace a deeper semantic
analyzer.  It makes the currently available staged facts explicit so that
later components can consume hardware vs service-critical startup actions
without re-parsing free text.
"""
from __future__ import annotations

import re

SCHEMA = "mango-structured-context/1"

SERVICE_KEYWORDS = (
    "httpd", "lighttpd", "nginx", "uhttpd", "goahead", "webs",
    "cfmd", "xmldb", "dnsmasq", "dropbear", "sshd", "telnetd",
    "mini_httpd", "thttpd",
)

HARDWARE_KEYWORDS = (
    "wifi", "wlan", "wireless", "radio", "led", "gpio", "watchdog",
    "mtd", "flash", "partition", "phy", "switch", "vconfig",
    "iwconfig", "ath", "cfg80211", "usb", "pci", "sfp", "mdev",
    "hotplug", "insmod", "rmmod", "modprobe", "/proc/dmu",
    "sys/class/net", "ifconfig", "brctl",
)

_SERVICE_RE = re.compile("|".join(re.escape(x) for x in SERVICE_KEYWORDS), re.I)
_HARDWARE_RE = re.compile("|".join(re.escape(x) for x in HARDWARE_KEYWORDS), re.I)


def classify_startup_line(line: str) -> str:
    """Return service_critical | hardware | neutral for one init-script line."""
    text = (line or "").strip()
    if not text or text.startswith("#"):
        return "neutral"
    if _SERVICE_RE.search(text):
        return "service_critical"
    if _HARDWARE_RE.search(text):
        return "hardware"
    return "neutral"


def build_structured_context(staged: dict, script_text: str | None = None) -> dict:
    """Build a compact structured context from a staged-discovery result."""
    briefing = staged.get("briefing") or {}
    facts = staged.get("facts") or {}
    if script_text is None:
        script_text = staged.get("script_text") or ""
    lines = [ln for ln in str(script_text).splitlines() if ln.strip()]
    if not lines:
        # Fall back to entrypoint strings from the fact extractor.
        for e in facts.get("service_entrypoints") or []:
            lines.append(str(e))

    classified = []
    for line in lines:
        cls = classify_startup_line(line)
        classified.append({"line": line[:500], "class": cls})
    suppression = [x for x in classified if x["class"] == "hardware"]
    service_critical = [x for x in classified if x["class"] == "service_critical"]

    return {
        "schema": SCHEMA,
        "service_script": staged.get("service_script"),
        "architecture": briefing.get("elf_arch_hints") or [],
        "service_binary": facts.get("service_binary"),
        "library_paths": list(facts.get("library_paths") or []),
        "config_files": list(facts.get("config_files") or []),
        "runtime_dirs": list(facts.get("runtime_dirs") or []),
        "service_entrypoints": list(facts.get("service_entrypoints") or []),
        "startup_classification": classified,
        "service_critical": service_critical,
        "suppression_manifest": [
            {"line": x["line"], "reason": "hardware-related keyword"}
            for x in suppression
        ],
        "notes": "Deterministic classification; service_critical takes precedence over hardware.",
    }

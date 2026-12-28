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
_ENV_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=")


def classify_startup_line(line: str) -> str:
    """Return service_critical | hardware | neutral for one init-script line."""
    text = (line or "").strip()
    if not text or text.startswith("#"):
        return "neutral"
    if _ENV_ASSIGN_RE.match(text):
        return "neutral"
    if _SERVICE_RE.search(text):
        return "service_critical"
    if _HARDWARE_RE.search(text):
        return "hardware"
    return "neutral"


def build_minimal_startup_plan(classified, suppression_manifest, service_script):
    """Build a heuristic minimal startup plan (FirmCure A.P.I-inspired).

    It keeps service-critical and neutral (mount/copy/env) lines in order and
    suppresses hardware lines into a manifest that can be brought back during
    repair.  The result is a *plan for the LLM*; it is not executed directly.
    """
    kept = []
    for item in classified:
        line = str(item.get("line") or "")
        stripped = line.strip()
        if item.get("class") == "hardware" or not stripped or stripped.startswith("#"):
            continue
        kept.append(line)
    head = "#!/bin/sh\n# Mango minimal startup plan (heuristic, not executed directly)\n"
    if service_script:
        head += f"# source: {service_script}\n"
    script = head + "\n".join(kept) + "\n" if kept else None
    return {
        "schema": "mango-startup-plan/1",
        "service_script": service_script,
        "script": script,
        "kept_lines": len(kept),
        "suppressed_lines": len(suppression_manifest or []),
        "suppression_manifest": list(suppression_manifest or []),
        "execute": False,
        "note": "Heuristic plan for AdapterComposer/AutoRepairLoop; "
                "hardware lines are suppressed and may be restored during repair.",
    }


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

    context = {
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
    context["minimal_startup_plan"] = build_minimal_startup_plan(
        classified, context["suppression_manifest"], context["service_script"])
    context["minimal_startup_script"] = context["minimal_startup_plan"]["script"]
    return context

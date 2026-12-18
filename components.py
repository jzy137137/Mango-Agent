"""Read component/version evidence from a firmware rootfs.

Only structured files are trusted; unknown versions stay unknown.
"""
from __future__ import annotations

import os
import re

OS_FILES = ("etc/openwrt_release", "etc/os-release", "etc/version",
            "etc/fw_version", "etc/buildinfo", "etc/version.txt")
PKG_FILES = ("var/lib/dpkg/status", "usr/lib/opkg/status",
             "var/lib/opkg/status", "usr/lib/ipkg/status")


def _read(root, rel, limit=4 << 20):
    path = os.path.join(root, *rel.split("/"))
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def _os_release(root, rel):
    text = _read(root, rel)
    if not text:
        return []
    fields = {}
    lines = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if "=" not in line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        fields[key.strip()] = value
        lines[key.strip()] = number
    name = fields.get("DISTRIB_ID") or fields.get("ID") or fields.get("NAME")
    version = (fields.get("DISTRIB_RELEASE") or fields.get("VERSION_ID")
               or fields.get("VERSION"))
    if not name and not version:
        return []
    return [{"name": name or "unknown", "version": version or "unknown",
             "source": rel, "evidence": {"path": rel, "line": lines.get("DISTRIB_RELEASE") or
                                         lines.get("VERSION_ID") or lines.get("ID") or 1}}]


def _packages(root, rel):
    text = _read(root, rel)
    if not text:
        return []
    out, name, version, name_line, version_line = [], None, None, 0, 0
    for number, line in enumerate(text.splitlines() + [""], 1):
        line = line.rstrip()
        if not line.strip():
            if name:
                out.append({"name": name, "version": version or "unknown",
                            "source": "package_db",
                            "evidence": {"path": rel, "line": version_line or name_line}})
            name = version = None
            name_line = version_line = 0
            continue
        if line.startswith("Package:"):
            name = line.split(":", 1)[1].strip()
            name_line = number
        elif line.startswith("Version:"):
            version = line.split(":", 1)[1].strip()
            version_line = number
    return out


def _binary_version(root):
    """Only strong version-like firmware strings; no guessing from function names."""
    for rel in ("bin/httpd", "usr/sbin/httpd", "bin/cgi-bin"):
        path = os.path.join(root, *rel.split("/"))
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as handle:
                data = handle.read(8 << 20)
        except OSError:
            continue
        found = sorted({item.decode("ascii", "ignore")
                        for item in re.findall(rb"(?<!\d)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?!\d)", data)})
        found = [value for value in found
                 if value != "0.0.0.0" and value != "255.255.255.255"
                 and not all(part == "0" for part in value.split("."))
                 and len(value) <= 24
                 and not value.startswith(("10.", "127.", "169.254.", "172.16.", "172.17.",
                                           "172.18.", "172.19.", "172.2", "172.30.", "172.31.",
                                           "192.168.", "1.0.0.0"))
                 and not value.endswith(".0")]
        if found:
            return [{"name": "firmware_string_version", "version": value,
                     "source": rel, "evidence": {"path": rel, "type": "binary_string"}}
                    for value in found[:3]]
    return []


def device_context(rootfs, vendor=None, products=None):
    """Build the context consumed by cve_applicability."""
    data = discover(rootfs)
    versions = [item["version"] for item in data["components"]
                if item["source"].startswith("bin/") and item["version"].count(".") == 3]
    return {"vendor": vendor or "",
            "products": list(products or []),
            "version": versions[0] if versions else "",
            "components": data["components"]}


def discover(root):
    components, seen = [], set()
    for rel in OS_FILES:
        for item in _os_release(root, rel):
            key = (item["name"], item["version"], item["source"])
            if key not in seen:
                seen.add(key)
                components.append(item)
    for rel in PKG_FILES:
        for item in _packages(root, rel):
            key = (item["name"], item["version"], item["source"])
            if key not in seen:
                seen.add(key)
                components.append(item)
    for item in _binary_version(root):
        key = (item["name"], item["version"], item["source"])
        if key not in seen:
            seen.add(key)
            components.append(item)
    return {"rootfs": os.path.abspath(root), "components": components,
            "coverage": {"os_files": [rel for rel in OS_FILES if os.path.isfile(os.path.join(root, *rel.split("/")))],
                         "package_db": [rel for rel in PKG_FILES if os.path.isfile(os.path.join(root, *rel.split("/")))],
                         "binary_version_strings": bool(components and any(c["source"].startswith("bin/") for c in components))}}

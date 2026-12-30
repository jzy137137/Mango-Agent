"""Generate an initial NVRAM image from rootfs default configuration.

Some Tenda-like firmware ships ``webroot_ro/nvram_default.cfg`` and
``webroot_ro/default.cfg`` but no populated ``/dev/nvram``.  Replaying the
daemon chain with only those defaults can leave cfmd crashing because the
defaults contain no MAC identity.  This module adds three deterministic
harness MAC placeholders when they are missing, then emits the NUL-separated
``key=value`` format used by the firmware's NVRAM shim.

The generated image is derived from rootfs data plus explicit synthetic MAC
defaults.  It is not a copy of a host NVRAM asset, and the metadata keeps the
synthetic keys visible for audit.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

SCHEMA = "mango-rootfs-nvram/1"
DEFAULT_SOURCES = (
    "webroot_ro/nvram_default.cfg",
    "webroot_ro/default.cfg",
)
DEFAULT_MAC_BASE = "00:11:22:33:44:55"
MAC_KEYS = ("et0macaddr", "0:macaddr", "1:macaddr")


def _parse_file(path: Path) -> tuple[dict[str, str], int]:
    values: dict[str, str] = {}
    invalid = 0
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if (not line or line.startswith("#")
                or line.startswith("Default")):
            continue
        if "=" not in line:
            invalid += 1
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            invalid += 1
            continue
        values[key] = value
    return values, invalid


def _mac_octets(text: str):
    parts = str(text or "").strip().split(":")
    if len(parts) != 6:
        return None
    try:
        octets = [int(part, 16) for part in parts]
    except ValueError:
        return None
    if any(value < 0 or value > 255 for value in octets):
        return None
    return bytes(octets)


def _mac_text(octets: bytes) -> str:
    return ":".join(f"{value:02X}" for value in octets)


def _advance_mac(octets: bytes, offset: int) -> bytes:
    value = (int.from_bytes(octets, "big") + int(offset)) & ((1 << 48) - 1)
    return value.to_bytes(6, "big")


def generate_from_rootfs(rootfs, *, sources=DEFAULT_SOURCES,
                         mac_base: str = DEFAULT_MAC_BASE) -> dict:
    """Return generated NVRAM text and audit metadata, or an explicit failure."""
    root = Path(rootfs)
    values: dict[str, str] = {}
    sources_used: list[str] = []
    warnings: list[str] = []
    invalid_total = 0
    for rel in sources:
        path = root / str(rel)
        if not path.is_file():
            continue
        try:
            parsed, invalid = _parse_file(path)
        except OSError as exc:                            # noqa: BLE001
            warnings.append(f"{rel}: {type(exc).__name__}: {exc}")
            continue
        if not parsed:
            continue
        values.update(parsed)
        sources_used.append(str(rel))
        invalid_total += invalid
    if not values:
        return {
            "schema": SCHEMA, "status": "unavailable",
            "reason": "no NVRAM default configuration found",
            "sources_used": [], "invalid_lines": invalid_total,
            "warnings": warnings, "keys": 0, "bytes": 0,
            "synthetic_keys": [], "synthetic_defaults": [],
            "text": "", "sha256": "",
        }

    base_octets = (_mac_octets(values.get("et0macaddr") or "")
                   or _mac_octets(mac_base)
                   or _mac_octets(DEFAULT_MAC_BASE))
    base_text = _mac_text(base_octets)
    synthetic: list[str] = []
    synthetic_defaults: list[dict] = []
    if not values.get("et0macaddr"):
        values["et0macaddr"] = base_text
        synthetic.append("et0macaddr")
        synthetic_defaults.append({
            "key": "et0macaddr", "value": base_text,
            "reason": "missing MAC identity; deterministic harness placeholder",
        })
    for offset, key in ((1, "0:macaddr"), (2, "1:macaddr")):
        if not values.get(key):
            value = _mac_text(_advance_mac(base_octets, offset))
            values[key] = value
            synthetic.append(key)
            synthetic_defaults.append({
                "key": key, "value": value,
                "reason": "missing MAC identity; derived from MAC base",
            })

    text = "\x00".join(f"{key}={value}" for key, value in values.items()) + "\x00"
    encoded = text.encode("utf-8")
    return {
        "schema": SCHEMA, "status": "generated",
        "sources_used": sources_used,
        "invalid_lines": invalid_total, "warnings": warnings,
        "keys": len(values), "bytes": len(encoded),
        "synthetic_keys": synthetic,
        "synthetic_defaults": synthetic_defaults,
        "mac_base": base_text,
        "text": text,
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


__all__ = [
    "SCHEMA", "DEFAULT_SOURCES", "DEFAULT_MAC_BASE", "MAC_KEYS",
    "generate_from_rootfs",
]

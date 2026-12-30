"""Build bounded internal-NVRAM candidates for AC15 feasibility testing.

This is evidence tooling, not product code.  The host NVRAM asset is read only
to build the comparison control and to report key differences; the internal
variants are generated from rootfs defaults plus generic VLAN placeholders.
"""
import json
import re
from pathlib import Path

ROOTFS = Path("/home/vboxuser/ac15-rootfs-clean-round39")
HOST_NVRAM = Path(
    "/home/vboxuser/mango-agent/data/service-profiles/"
    "ac15-httpd.assets/nvram")
OUT = Path("/tmp/nvram-variants")
SUMMARY = Path("/tmp/nvram-variants-summary.json")


def parse_cfg(path):
    values = {}
    for line in path.read_text(
            encoding="utf-8-sig", errors="replace").splitlines():
        line = line.rstrip("\r")
        if (not line or line.startswith("#") or line.startswith("Default")
                or "=" not in line):
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            values[key] = value
    return values


def encode(values):
    return b"\x00".join(
        key.encode("latin-1", "replace") + b"="
        + value.encode("latin-1", "replace")
        for key, value in values.items()) + b"\x00"


base = {}
for name in ("nvram_default.cfg", "default.cfg"):
    base.update(parse_cfg(ROOTFS / "webroot_ro" / name))

host_raw = HOST_NVRAM.read_bytes()
host = {}
for record in host_raw.split(b"\x00"):
    if b"=" not in record:
        continue
    key, value = record.split(b"=", 1)
    host[key.strip().decode("latin-1", "replace")] = value.decode(
        "latin-1", "replace")

vlan = dict(base)
for number in range(0, 4095):
    vlan.setdefault(f"vlan{number}ports", "")

vlan1 = dict(vlan)
vlan1["vlan1ports"] = "1 2 3 4 5*"

full = dict(vlan1)
full["et0macaddr"] = "00:11:22:33:44:55"
full["0:macaddr"] = "00:11:22:33:44:56"
full["1:macaddr"] = "00:11:22:33:44:57"
full["default_nvram"] = "default_nvram"
full["redirect_flag"] = "1"
full["mes"] = base.get("acs_ifnames", "eth1 eth2")

macs = {
    "et0macaddr": "00:11:22:33:44:55",
    "0:macaddr": "00:11:22:33:44:56",
    "1:macaddr": "00:11:22:33:44:57",
}
misc = dict(macs)
misc["default_nvram"] = "default_nvram"
misc["redirect_flag"] = "1"
misc["mes"] = base.get("acs_ifnames", "eth1 eth2")

variants = {
    "host_control": host_raw,
    "base_defaults": encode(base),
    "vlan_empty": encode(vlan),
    "vlan1_value": encode(vlan1),
    "vlan1_value_misc": encode(full),
    "base_plus_misc": encode({**base, **misc}),
    "base_plus_macs": encode({**base, **macs}),
    "base_plus_default_nvram": encode(
        {**base, "default_nvram": "default_nvram"}),
    "base_plus_mes": encode(
        {**base, "mes": base.get("acs_ifnames", "eth1 eth2")}),
    "base_plus_redirect": encode({**base, "redirect_flag": "1"}),
    "base_plus_macs_default": encode(
        {**base, **macs, "default_nvram": "default_nvram"}),
    "base_plus_misc_no_macs": encode({
        **base, "default_nvram": "default_nvram",
        "redirect_flag": "1",
        "mes": base.get("acs_ifnames", "eth1 eth2")}),
}
OUT.mkdir(parents=True, exist_ok=True)
summary = {
    "rootfs": str(ROOTFS),
    "sources": [
        "webroot_ro/nvram_default.cfg",
        "webroot_ro/default.cfg",
    ],
    "host_unique_keys": len(host),
    "base_unique_keys": len(base),
    "variants": {},
}
for name, data in variants.items():
    path = OUT / f"{name}.bin"
    path.write_bytes(data)
    values = {}
    for record in data.split(b"\x00"):
        if b"=" not in record:
            continue
        key, value = record.split(b"=", 1)
        values[key.strip().decode("latin-1", "replace")] = value.decode(
            "latin-1", "replace")
    summary["variants"][name] = {
        "path": str(path),
        "bytes": len(data),
        "unique_keys": len(values),
        "missing_host_keys": len(set(host) - set(values)),
        "extra_vs_host": len(set(values) - set(host)),
        "nonempty_keys": sum(1 for value in values.values() if value),
        "vlan_keys": sum(1 for key in values
                         if re.fullmatch(r"vlan\d+ports", key)),
        "vlan1ports": values.get("vlan1ports"),
    }
SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                   encoding="utf-8")
print(json.dumps(summary, ensure_ascii=False, indent=2))

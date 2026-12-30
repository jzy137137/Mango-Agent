import copy
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_runner


BASE = Path("/home/vboxuser/firmagent-internal-nvram")
ROOTFS = BASE / "rootfs"
REPORTS = BASE / "reports"
BINARY = ROOTFS / "bin" / "httpd"
ACCEPTED = Path("/tmp/ac15-accepted-adapter.json")
MODIFIED = BASE / "internal-nvram-adapter.json"
SUMMARY = Path("/tmp/ac15-internal-nvram-summary.json")
RESULT = Path("/tmp/ac15-internal-nvram-result.json")


def parse_key_values(paths):
    values = {}
    order = []
    bad = 0
    for path in paths:
        if not path.is_file():
            continue
        for line in path.read_text(
                encoding="utf-8-sig", errors="replace").splitlines():
            line = line.rstrip("\r")
            if not line or line.startswith("#") or line.startswith("Default") \
                    or line.startswith("urlgroup."):
                continue
            if "=" not in line:
                bad += 1
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if not key:
                bad += 1
                continue
            if key not in values:
                order.append(key)
            values[key] = value
    return values, order, bad


summary = {
    "schema": "mango-ac15-internal-nvram/1",
    "rootfs": str(ROOTFS),
    "reports": str(REPORTS),
    "binary": str(BINARY),
    "fresh_host_nvram_copy": False,
    "runtime_assisted": True,
    "runtime_assistance": "host libnvram_shim.so + LD_PRELOAD; nvram data generated from rootfs defaults",
}
started = time.monotonic()
try:
    values, order, bad = parse_key_values([
        ROOTFS / "webroot_ro" / "nvram_default.cfg",
        ROOTFS / "webroot_ro" / "default.cfg",
    ])
    nvram = b"\0".join(
        (key + "=" + values[key]).encode("utf-8") for key in order
    ) + b"\0"
    summary["internal_nvram"] = {
        "sources": ["webroot_ro/nvram_default.cfg", "webroot_ro/default.cfg"],
        "keys": len(order),
        "bytes": len(nvram),
        "invalid_lines": bad,
        "critical_keys_present": {
            key: key in values for key in (
                "lan_ifname", "br0_ifname", "wan_ifname", "wan_ifnames",
                "http_username", "http_passwd", "wl0_ssid", "wl1_ssid",
            )
        },
    }
    adapter = json.loads(ACCEPTED.read_text(encoding="utf-8-sig"))
    modified = copy.deepcopy(adapter)
    changed = []
    for action in modified.get("actions") or []:
        steps = []
        for step in action.get("steps") or []:
            args = step.get("args") or {}
            if (step.get("kind") == "copy_host_file"
                    and str(args.get("dst") or "") == "/dev/nvram"):
                changed.append("removed host nvram copy")
                steps.append({
                    "kind": "write_text",
                    "args": {
                        "path": "/dev/nvram",
                        "text": nvram.decode("utf-8"),
                    },
                })
                continue
            if (step.get("kind") == "copy_host_file"
                    and str(args.get("dst") or "") == "/lib/libnvram_shim.so"):
                changed.append(
                    "removed host shim copy (shim preinstalled in rootfs)")
                continue
            steps.append(step)
        action["steps"] = steps
    if not changed:
        raise RuntimeError("accepted adapter had no host nvram copy to replace")
    MODIFIED.write_text(
        json.dumps(modified, ensure_ascii=False, indent=2), encoding="utf-8")
    summary["adapter_modification"] = changed
    summary["adapter_sha256"] = __import__("hashlib").sha256(
        MODIFIED.read_bytes()).hexdigest()
    result = new_firmware_runner.run_new_firmware(
        str(ROOTFS), str(REPORTS), str(BINARY), str(MODIFIED),
        host=None, port=80, arch="armel", timeout=4.0, max_payloads=6,
        auto_endpoint=True, use_support_profile=False,
        coverage_feedback=False, service_identity_gate=False,
        service_identity_record=True, log=print)
    RESULT.write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    summary.update({
        "stage": result.get("stage"),
        "status": result.get("status"),
        "record_count": result.get("record_count"),
        "positive_count": result.get("positive_count"),
        "note": result.get("note"),
        "accepted": result.get("stage") == "dynamic_done",
    })
except Exception as exc:  # noqa: BLE001
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["elapsed_s"] = round(time.monotonic() - started, 1)
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    SUMMARY.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

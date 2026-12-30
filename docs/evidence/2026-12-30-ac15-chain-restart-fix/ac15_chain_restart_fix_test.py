import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_runner


rootfs = "/home/vboxuser/ac15-chain-restart-run/rootfs"
reports = "/home/vboxuser/ac15-chain-restart-run/reports"
binary = rootfs + "/bin/httpd"
adapter_path = "/tmp/ac15-chain-accepted.json"
staged_path = "/tmp/ac15-chain-staged.json"
started = time.time()
summary = {
    "schema": "mango-ac15-chain-restart-fix/1",
    "label": "same Round 21 accepted adapter on fresh rootfs/reports",
    "rootfs": rootfs,
    "reports": reports,
    "binary": binary,
    "arch": "armel",
    "support_profile_enabled": False,
    "runtime_assisted": True,
    "runtime_assistance": {
        "source": "Round 21 accepted adapter runtime_probe assets",
        "host_assets": [
            {"src": "/home/vboxuser/ac15-shim-assets/libnvram_shim.so",
             "dst": "/lib/libnvram_shim.so"},
            {"src": "/home/vboxuser/ac15-shim-assets/nvram",
             "dst": "/dev/nvram"},
        ],
        "env": {"QEMU_SET_ENV": "LD_PRELOAD=/lib/libnvram_shim.so"},
        "not_strict_profile_less": True,
    },
}
try:
    result = new_firmware_runner.run_new_firmware_with_repair(
        rootfs, reports, binary, staged_path, adapter_path,
        host="192.168.0.1", port=80, arch="armel",
        timeout=4.0, max_payloads=6, auto_endpoint=True,
        chat=None, max_rounds=1, acceptance=None,
        repair_max_tokens=3000, use_support_profile=False,
        coverage_feedback=False, init_runtime_probe=False,
        service_identity_gate=False, service_identity_record=True,
        log=print)
    result["runtime_assisted"] = True
    result["runtime_assistance"] = summary["runtime_assistance"]
    Path("/tmp/ac15-chain-restart-fix-result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    verdicts = Counter()
    for record in result.get("records") or []:
        for key, value in (record.get("dynamic_verdicts") or {}).items():
            verdicts[key] += int(value or 0)
    restarts = result.get("service_restarts") or []
    summary.update({
        "stage": result.get("stage"),
        "status": result.get("status"),
        "record_count": result.get("record_count"),
        "positive_count": result.get("positive_count"),
        "positive_functions": result.get("positive_functions"),
        "service_restart_count": len(restarts),
        "report_restart_count": sum(
            1 for item in restarts if item.get("scope") == "report"),
        "chain_restart_count": sum(
            1 for item in restarts if item.get("scope") == "chain"),
        "service_restarts": [
            {
                "scope": item.get("scope"),
                "before_folder": item.get("before_folder"),
                "before_chain_index": item.get("before_chain_index"),
                "function": item.get("function"),
                "status": item.get("status"),
                "ok": item.get("ok"),
                "identity_verified": (item.get("service_identity") or {}).get(
                    "verified"),
            }
            for item in restarts
        ],
        "verdict_totals": dict(verdicts),
        "dynamic_support_profile_enabled": result.get(
            "dynamic_support_profile_enabled"),
        "dynamic_profiles_used": result.get("dynamic_profiles_used"),
        "elapsed_s": round(time.time() - started, 1),
    })
except Exception as exc:
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    Path("/tmp/ac15-chain-restart-fix-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

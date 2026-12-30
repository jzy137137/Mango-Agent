import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_runner
from mango.dynamic import new_firmware_pipeline


rootfs = "/home/vboxuser/asus-strict-adapter/rootfs"
reports = "/home/vboxuser/asus-strict-adapter/reports"
binary = rootfs + "/usr/sbin/httpd"
adapter_path = "/tmp/asus-accepted-adapter.json"
staged_path = "/tmp/asus-staged.json"
started = time.time()
adapter = json.loads(Path(adapter_path).read_text(encoding="utf-8-sig"))
assistance = new_firmware_pipeline.runtime_assistance(adapter)
summary = {
    "schema": "mango-asus-rt-ax86u-pro-strict-adapter-acceptance/1",
    "target": "ASUS RT-AX86U Pro",
    "rootfs": rootfs,
    "reports": reports,
    "binary": binary,
    "arch": "armel",
    "read_only_acceptance": True,
    "truth_supplied": False,
    "fresh_discovery_performed": False,
    "adapter_reused_from": "docs/evidence/2026-12-26-asus-e2e/accepted_adapter.json",
    "adapter_actions": [a.get("name") for a in adapter.get("actions") or []],
    "adapter_acceptance": adapter.get("acceptance"),
    "support_profile_enabled": False,
    "runtime_profiles_enabled": False,
    "auto_hints_enabled": False,
    "hints": [],
    "coverage_feedback_enabled": False,
    "init_runtime_probe_enabled": False,
    "firmagent_assist_enabled": False,
    "service_identity_record": True,
    "service_identity_gate": True,
    "runtime_asset_roots": "",
    "model_used_in_this_run": False,
    "runtime_assisted": assistance["runtime_assisted"],
    "runtime_assistance": assistance,
}
try:
    result = new_firmware_runner.run_new_firmware_with_repair(
        rootfs, reports, binary, staged_path, adapter_path,
        host="127.0.0.1", port=80, arch="armel",
        timeout=4.0, max_payloads=6, auto_endpoint=True,
        chat=None, max_rounds=1,
        acceptance=adapter.get("acceptance") or [
            {"kind": "http_status", "status": 200}],
        repair_max_tokens=3000, use_support_profile=False,
        coverage_feedback=False, init_runtime_probe=False,
        service_identity_gate=True, service_identity_record=True,
        log=print)
    Path("/tmp/asus-strict-adapter-result.json").write_text(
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
    Path("/tmp/asus-strict-adapter-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

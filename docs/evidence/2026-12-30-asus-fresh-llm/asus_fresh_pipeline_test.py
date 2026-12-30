import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_pipeline


ROOTFS = "/home/vboxuser/asus-fresh-llm/rootfs"
REPORTS = "/home/vboxuser/asus-fresh-llm/reports"
BINARY = ROOTFS + "/usr/sbin/httpd"
CONFIG = "/tmp/asus-config.json"
OUTDIR = "/home/vboxuser/asus-fresh-llm/out"
SUMMARY = Path("/tmp/asus-fresh-summary.json")
RESULT = Path("/tmp/asus-fresh-result.json")

started = time.time()
config_data = json.loads(Path(CONFIG).read_text(encoding="utf-8-sig"))
api_key_env = config_data.get("api_key_env") or ""
summary = {
    "schema": "mango-asus-rt-ax86u-pro-fresh-llm/1",
    "target": "ASUS RT-AX86U Pro",
    "rootfs": ROOTFS,
    "reports": REPORTS,
    "binary": BINARY,
    "arch": "armel",
    "read_only_acceptance": True,
    "truth_supplied": False,
    "fresh_discovery_performed": True,
    "support_profile_enabled": False,
    "runtime_profiles_enabled": False,
    "auto_hints_enabled": False,
    "hints": [],
    "coverage_feedback_enabled": False,
    "init_runtime_probe_enabled": False,
    "firmagent_assist_enabled": False,
    "service_identity_record": True,
    "service_identity_gate": False,
    "llm_base_url": config_data.get("llm_base_url"),
    "llm_model": config_data.get("llm_model"),
    "model_api_key_env": api_key_env,
    "model_api_key_present": bool(os.environ.get(api_key_env))
    if api_key_env else False,
    "budget_requested": {
        "max_rounds": 8,
        "max_calls": 16,
        "max_total_tokens": 1000000,
        "repair_max_tokens": 24000,
    },
}
try:
    result = new_firmware_pipeline.run_local_pipeline(
        ROOTFS, REPORTS, BINARY, CONFIG, outdir=OUTDIR,
        acceptance=None, hints=[], host=None, port=80, arch="armel",
        timeout=4.0, max_payloads=6, auto_endpoint=True,
        max_rounds=8, max_calls=16, max_total_tokens=1000000,
        repair_max_tokens=24000, chat=None, evidence_dir=None,
        auto_hints_enabled=False, log=print,
        use_support_profile=False, use_runtime_profiles=False,
        coverage_feedback=False, init_runtime_probe=False,
        firmagent_assist=False, service_identity_gate=False,
        service_identity_record=True)
    pipeline = result.get("pipeline") or {}
    RESULT.write_text(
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
        "verdict_totals": dict(verdicts),
        "dynamic_support_profile_enabled": result.get(
            "dynamic_support_profile_enabled"),
        "dynamic_profiles_used": result.get("dynamic_profiles_used"),
        "pipeline_metadata": {
            key: pipeline.get(key)
            for key in (
                "mode", "profile_assisted", "support_profile_used",
                "runtime_profiles_used", "auto_hints_used",
                "init_runtime_probe_enabled", "runtime_assisted",
                "runtime_assistance", "budget",
            )
        },
        "run_conditions_inputs": (
            ((result.get("run_conditions") or {}).get("canonical") or {})
            .get("inputs")),
        "run_conditions_missing": (
            (result.get("run_conditions") or {}).get("missing")),
        "elapsed_s": round(time.time() - started, 1),
    })
except Exception as exc:  # noqa: BLE001
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    SUMMARY.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

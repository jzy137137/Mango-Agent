import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_pipeline


rootfs = "/home/vboxuser/ac15-full-pipeline-v2-run/rootfs"
reports = "/home/vboxuser/ac15-full-pipeline-v2-run/reports"
binary = rootfs + "/bin/httpd"
config = "/tmp/ac15-config-v2.json"
outdir = "/home/vboxuser/ac15-full-pipeline-v2-run/out"
summary_path = "/tmp/ac15-full-pipeline-v2-summary.json"
result_path = "/tmp/ac15-full-pipeline-v2-result.json"
started = time.time()
summary = {
    "schema": "mango-ac15-full-pipeline-round2/1",
    "label": "Round 21 full local pipeline with local dynamic restart fix",
    "rootfs": rootfs,
    "reports": reports,
    "binary": binary,
    "arch": "armel",
    "support_profile_enabled": False,
    "runtime_profiles_enabled": False,
    "auto_hints_enabled": False,
    "coverage_feedback_enabled": False,
    "init_runtime_probe_enabled": False,
    "firmagent_assist_enabled": False,
    "service_identity_record": True,
    "service_identity_gate": False,
    "runtime_asset_roots": os.environ.get("MANGO_PROBE_ASSET_ROOTS", ""),
    "model_api_key_present": bool(os.environ.get("MANGO_AGENT_API_KEY")),
}
try:
    result = new_firmware_pipeline.run_local_pipeline(
        rootfs, reports, binary, config, outdir=outdir,
        acceptance=None, hints=[], host=None, port=80, arch="armel",
        timeout=4.0, max_payloads=6, auto_endpoint=True,
        max_rounds=4, max_calls=8, max_total_tokens=60000,
        repair_max_tokens=3000, chat=None, evidence_dir=None,
        auto_hints_enabled=False, log=print,
        use_support_profile=False, use_runtime_profiles=False,
        coverage_feedback=False, init_runtime_probe=False,
        firmagent_assist=False, service_identity_gate=False,
        service_identity_record=True)
    runtime_assisted = False
    accepted = result.get("accepted_adapter") or {}
    for action in accepted.get("actions") or []:
        for step in action.get("steps") or []:
            args = step.get("args") or {}
            if step.get("kind") == "copy_host_file":
                runtime_assisted = True
            if (step.get("kind") == "start_process"
                    and "QEMU_SET_ENV" in (args.get("env") or {})):
                runtime_assisted = True
    result["runtime_assisted"] = runtime_assisted
    if runtime_assisted:
        result["runtime_assistance"] = {
            "source": "runtime_probe.host_assets via MANGO_PROBE_ASSET_ROOTS",
            "assets": [
                "/home/vboxuser/ac15-shim-assets/libnvram_shim.so",
                "/home/vboxuser/ac15-shim-assets/nvram",
            ],
            "not_strict_profile_less": True,
        }
    Path(result_path).write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    verdicts = Counter()
    for record in result.get("records") or []:
        for key, value in (record.get("dynamic_verdicts") or {}).items():
            verdicts[key] += int(value or 0)
    pipeline = result.get("pipeline") or {}
    summary.update({
        "stage": result.get("stage"),
        "status": result.get("status"),
        "runtime_assisted": runtime_assisted,
        "record_count": result.get("record_count"),
        "positive_count": result.get("positive_count"),
        "positive_functions": result.get("positive_functions"),
        "service_restart_count": len(result.get("service_restarts") or []),
        "service_restart_statuses": [
            {
                "before_folder": item.get("before_folder"),
                "status": item.get("status"),
                "ok": item.get("ok"),
                "identity_verified": (item.get("service_identity") or {}).get(
                    "verified"),
            }
            for item in (result.get("service_restarts") or [])
        ],
        "verdict_totals": dict(verdicts),
        "dynamic_support_profile_enabled": result.get(
            "dynamic_support_profile_enabled"),
        "dynamic_profiles_used": result.get("dynamic_profiles_used"),
        "pipeline_metadata": {
            key: pipeline.get(key)
            for key in (
                "mode", "profile_assisted", "support_profile_used",
                "runtime_profiles_used", "auto_hints_used",
                "init_runtime_probe_enabled", "budget",
            )
        },
        "elapsed_s": round(time.time() - started, 1),
    })
except Exception as exc:
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    Path(summary_path).write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

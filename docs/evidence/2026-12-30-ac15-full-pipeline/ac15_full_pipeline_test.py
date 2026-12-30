import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_pipeline


rootfs = "/home/vboxuser/ac15-full-pipeline-run/rootfs"
reports = "/home/vboxuser/ac15-full-pipeline-run/reports"
binary = rootfs + "/bin/httpd"
config = "/tmp/ac15-config.json"
outdir = "/home/vboxuser/ac15-full-pipeline-run/out"
summary_path = "/tmp/ac15-full-pipeline-summary.json"
started = time.time()
summary = {
    "schema": "mango-ac15-full-pipeline/1",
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
            if (step.get("kind") == "copy_host_file"
                    and args.get("dst") in ("/lib/libnvram_shim.so",
                                            "/dev/nvram")):
                runtime_assisted = True
            if (step.get("kind") == "start_process"
                    and "LD_PRELOAD=/lib/libnvram_shim.so"
                    in str((args.get("env") or {}).get("QEMU_SET_ENV") or "")):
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
    Path("/tmp/ac15-full-pipeline-result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    summary["stage"] = result.get("stage")
    summary["status"] = result.get("status")
    summary["runtime_assisted"] = runtime_assisted
    summary["record_count"] = result.get("record_count")
    summary["positive_count"] = result.get("positive_count")
    summary["positive_functions"] = result.get("positive_functions")
    summary["elapsed_s"] = round(time.time() - started, 1)
except Exception as exc:
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    Path(summary_path).write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

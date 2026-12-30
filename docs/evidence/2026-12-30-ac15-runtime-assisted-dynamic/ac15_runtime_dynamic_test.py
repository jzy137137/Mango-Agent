import copy
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import adapter_executor, init_runtime, new_firmware_runner, runtime_env


rootfs = "/home/vboxuser/ac15-runtime-dynamic/rootfs"
reports = "/home/vboxuser/ac15-runtime-dynamic/reports"
binary = rootfs + "/bin/httpd"
adapter_path = "/tmp/ac15-runtime-accepted.json"
adapter = json.loads(Path(adapter_path).read_text(encoding="utf-8-sig"))
summary = {
    "schema": "mango-ac15-runtime-assisted-dynamic/1",
    "rootfs": rootfs,
    "reports": reports,
    "binary": binary,
    "arch": "armel",
    "host": "192.168.0.1",
    "port": 80,
    "support_profile_enabled": False,
    "runtime_assisted": True,
    "runtime_assistance": {
        "source": "runtime_probe.host_assets / data/service-profiles/ac15-httpd.assets",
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
executor = None
started = time.time()
try:
    runtime_env.ensure_proc_mounts(rootfs, log=print)
    executor = adapter_executor.AdapterExecutor(
        rootfs, timeout=20.0, http_host="192.168.0.1", http_port=80)
    summary["preflight_warnings"] = executor.preflight(adapter)
    run = executor.run(adapter)
    accepted = executor.finalize_acceptance(adapter, run)
    summary["adapter_status"] = accepted.get("status")
    if accepted.get("status") not in ("accepted", "executed"):
        summary["error"] = "adapter did not accept"
    else:
        identity = init_runtime.verify_listener_identity(
            rootfs, host="192.168.0.1", port=80,
            expected_binaries=["/bin/httpd"])
        summary["initial_service_identity"] = {
            "verified": identity.get("verified"),
            "expected_binaries": identity.get("expected_binaries"),
            "expected_binary_sha256": identity.get("expected_binary_sha256"),
            "matched_count": len(identity.get("matched") or []),
        }
        live = new_firmware_runner.run_new_firmware_live(
            rootfs, reports, binary, adapter_path,
            host="192.168.0.1", port=80, arch="armel",
            timeout=4.0, max_payloads=6, auto_endpoint=True,
            use_support_profile=False, coverage_feedback=False,
            service_identity_record=True, service_identity_gate=False,
            log=print)
        live["runtime_assistance"] = copy.deepcopy(
            summary["runtime_assistance"])
        live["runtime_assisted"] = True
        Path("/tmp/ac15-runtime-assisted-dynamic-result.json").write_text(
            json.dumps(live, ensure_ascii=False, indent=2), encoding="utf-8")
        summary["live_stage"] = live.get("stage")
        summary["record_count"] = live.get("record_count")
        summary["positive_count"] = live.get("positive_count")
        summary["positive_functions"] = live.get("positive_functions")
        summary["dynamic_session_identity"] = live.get("service_identity")
        summary["dynamic_verdicts"] = {
            record.get("function"): record.get("dynamic_verdicts")
            for record in (live.get("records") or [])
            if isinstance(record, dict)
        }
        summary["elapsed_s"] = round(time.time() - started, 1)
except Exception as exc:
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    try:
        if executor is not None:
            executor.terminate_children()
            executor.cleanup_interfaces()
    except Exception as exc:
        summary["cleanup_error"] = f"{type(exc).__name__}: {exc}"
    try:
        new_firmware_runner._terminate_rootfs_processes(rootfs)
    except Exception as exc:
        summary["kill_error"] = f"{type(exc).__name__}: {exc}"
    try:
        runtime_env.release_proc_mounts(rootfs, log=print)
    except Exception as exc:
        summary["umount_error"] = f"{type(exc).__name__}: {exc}"
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    Path("/tmp/ac15-runtime-assisted-dynamic-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))

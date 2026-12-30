import copy
import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import adapter_executor, init_runtime, new_firmware_runner, runtime_env


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tail(path, limit=1500):
    try:
        return Path(path).read_bytes()[-limit:].decode("utf-8", "replace")
    except OSError as exc:
        return f"{type(exc).__name__}: {exc}"


variant = sys.argv[1]
rootfs = f"/home/vboxuser/ac15-r16-{variant}/rootfs"
adapter = json.loads(
    Path("/tmp/ac15-v4-final-adapter.json").read_text(encoding="utf-8-sig"))
assets = Path("/home/vboxuser/ac15-shim-assets")
augmented = copy.deepcopy(adapter)
steps = [{
    "kind": "copy_host_file",
    "args": {"src": str(assets / "libnvram_shim.so"),
             "dst": "/lib/libnvram_shim.so"},
}]
if variant == "shim_nvram":
    steps.append({
        "kind": "copy_host_file",
        "args": {"src": str(assets / "nvram"), "dst": "/dev/nvram"},
    })
elif variant == "shim_empty":
    steps.append({
        "kind": "write_text",
        "args": {"path": "/dev/nvram", "text": ""},
    })
elif variant != "shim_only":
    raise SystemExit(f"unknown variant: {variant}")
augmented["actions"].insert(2, {"name": "runtime_nvram_probe", "steps": steps})
for action in augmented["actions"]:
    for step in action.get("steps") or []:
        if (step.get("kind") == "start_process"
                and (step.get("args") or {}).get("argv")
                in (["/bin/cfmd"], ["/bin/httpd"])):
            step.setdefault("args", {}).setdefault("env", {})[
                "QEMU_SET_ENV"] = "LD_PRELOAD=/lib/libnvram_shim.so"

Path(f"/tmp/ac15-r16-{variant}-adapter.json").write_text(
    json.dumps(augmented, ensure_ascii=False, indent=2), encoding="utf-8")
summary = {
    "schema": "mango-ac15-nvram-runtime/1",
    "variant": variant,
    "rootfs": rootfs,
    "host": "192.168.0.1",
    "port": 80,
    "wait_timeout_s": 20.0,
    "assistance": {
        "libnvram_shim_sha256": sha(assets / "libnvram_shim.so"),
        "nvram_data_sha256": sha(assets / "nvram"),
        "device_nvram": {
            "shim_nvram": "copied host NVRAM data",
            "shim_empty": "empty regular file",
            "shim_only": "not created by this harness",
        }[variant],
        "ld_preload": "/lib/libnvram_shim.so applied to cfmd and httpd",
    },
}
executor = None
started = time.time()
try:
    runtime_env.ensure_proc_mounts(rootfs, log=print)
    executor = adapter_executor.AdapterExecutor(
        rootfs, timeout=20.0, http_host="192.168.0.1", http_port=80)
    summary["preflight_warnings"] = executor.preflight(augmented)
    run = executor.run(augmented)
    accepted = executor.finalize_acceptance(augmented, run)
    summary["adapter_status"] = accepted.get("status")
    summary["elapsed_s"] = round(time.time() - started, 2)
    summary["adapter_steps"] = [
        {
            "action": item.get("action"),
            "kind": (item.get("step") or {}).get("kind"),
            "ok": bool((item.get("result") or {}).get("ok")),
            "status": (item.get("result") or {}).get("status"),
            "host": (item.get("result") or {}).get("host"),
            "port": (item.get("result") or {}).get("port"),
        }
        for item in accepted.get("history", [])
    ]
    summary["process_log_tails"] = [
        {"pid": item.get("proc").pid, "tail": tail(item.get("log"))}
        for item in (executor._processes or [])
    ]
    snap = init_runtime.scan_process_tree(rootfs)
    summary["scan_summary"] = snap.get("summary")
    summary["listeners"] = [
        {
            "protocol": item.get("protocol"),
            "address": item.get("address"),
            "port": item.get("port"),
            "owners": [
                {"pid": owner.get("pid"),
                 "target_binary": owner.get("target_binary"),
                 "binary_sha256": owner.get("binary_sha256")}
                for owner in (item.get("owners") or [])
            ],
        }
        for item in (snap.get("listeners") or [])
        if int(item.get("port") or 0) == 80
    ]
    if accepted.get("status") in ("accepted", "executed"):
        identity = init_runtime.verify_listener_identity(
            rootfs, host="192.168.0.1", port=80,
            expected_binaries=["/bin/httpd"])
        summary["service_identity"] = {
            "verified": identity.get("verified"),
            "expected_binaries": identity.get("expected_binaries"),
            "expected_binary_sha256": identity.get("expected_binary_sha256"),
            "matched_count": len(identity.get("matched") or []),
        }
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
    out = Path(f"/tmp/ac15-r16-{variant}-summary.json")
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    print(f"SUMMARY_PATH={out}")

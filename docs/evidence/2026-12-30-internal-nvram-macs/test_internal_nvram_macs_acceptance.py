import copy
import hashlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic import new_firmware_runner, nvram_defaults


BASE = Path("/home/vboxuser/firmagent-internal-nvram-macs")
ROOTFS = BASE / "rootfs"
REPORTS = Path(os.environ.get(
    "NV_ACCEPT_REPORTS") or (BASE / "reports"))
BINARY = ROOTFS / "bin" / "httpd"
ACCEPTED = Path("/tmp/ac15-accepted-adapter.json")
MODIFIED = BASE / "internal-nvram-adapter.json"
LABEL = os.environ.get("NV_ACCEPT_LABEL") or "full"
NVRAM_STEP = os.environ.get("NV_ACCEPT_NVRAM_STEP") or "write_text"
SUMMARY = Path(f"/tmp/ac15-internal-nvram-macs-{LABEL}-summary.json")
RESULT = Path(f"/tmp/ac15-internal-nvram-macs-{LABEL}-result.json")

summary = {
    "schema": "mango-ac15-internal-nvram-macs/1",
    "label": LABEL,
    "rootfs": str(ROOTFS),
    "reports": str(REPORTS),
    "binary": str(BINARY),
    "fresh_host_nvram_copy": False,
    "host_shim_copy": False,
    "shim_preinstalled_in_rootfs": True,
    "nvram_step_kind": NVRAM_STEP,
    "runtime_assisted": True,
    "runtime_assistance": (
        "host libnvram_shim.so + LD_PRELOAD; NVRAM data generated from "
        "rootfs defaults plus deterministic synthetic MAC placeholders; "
        "no host nvram data copy"),
}
started = time.monotonic()
try:
    generated = nvram_defaults.generate_from_rootfs(ROOTFS)
    if generated.get("status") != "generated":
        raise RuntimeError(
            "NVRAM generation failed: "
            + str(generated.get("reason") or generated))
    summary["internal_nvram"] = {
        "sources_used": generated.get("sources_used"),
        "keys": generated.get("keys"),
        "bytes": generated.get("bytes"),
        "invalid_lines": generated.get("invalid_lines"),
        "synthetic_keys": generated.get("synthetic_keys"),
        "synthetic_defaults": generated.get("synthetic_defaults"),
        "sha256": generated.get("sha256"),
    }
    (BASE / "generated-nvram.bin").write_text(
        generated["text"], encoding="utf-8")
    adapter = json.loads(ACCEPTED.read_text(encoding="utf-8-sig"))
    modified = copy.deepcopy(adapter)
    changed = []
    for action in modified.get("actions") or []:
        steps = []
        for step in action.get("steps") or []:
            args = step.get("args") or {}
            if (step.get("kind") == "copy_host_file"
                    and str(args.get("dst") or "") == "/dev/nvram"):
                changed.append(
                    "replaced host nvram copy with generated rootfs NVRAM")
                if NVRAM_STEP == "write_nvram_defaults":
                    steps.append({
                        "kind": "write_nvram_defaults",
                        "args": {"path": "/dev/nvram"},
                    })
                else:
                    steps.append({
                        "kind": "write_text",
                        "args": {
                            "path": "/dev/nvram",
                            "text": generated["text"],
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
    if not any("nvram" in item for item in changed):
        raise RuntimeError(
            "accepted adapter had no host nvram copy to replace")
    MODIFIED.write_text(
        json.dumps(modified, ensure_ascii=False, indent=2), encoding="utf-8")
    summary["adapter_modification"] = changed
    summary["adapter_sha256"] = hashlib.sha256(
        MODIFIED.read_bytes()).hexdigest()
    report_dirs = [
        item.name for item in sorted(REPORTS.iterdir())
        if (item / "report.json").is_file()]
    summary["report_dirs"] = report_dirs
    summary["report_dir_count"] = len(report_dirs)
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
        "positive_functions": result.get("positive_functions"),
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

import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic.new_firmware_runner import run_new_firmware_with_repair
from mango.dynamic import runtime_env
from mango.dynamic.adapter_executor import AdapterExecutor


_original_executor_run = AdapterExecutor.run
_original_executor_init = AdapterExecutor.__init__


def _init_with_remote_cli_timeout(self, rootfs, *, timeout=30.0, **kwargs):
    """Match the pipeline's remote adapter_executor CLI timeout (30s)."""
    return _original_executor_init(self, rootfs, timeout=30.0, **kwargs)


AdapterExecutor.__init__ = _init_with_remote_cli_timeout


def _run_with_proc_mounts(self, adapter):
    """Match adapter_executor CLI: mount proc/sys before running steps."""
    runtime_env.ensure_proc_mounts(self.root, log=print)
    result = _original_executor_run(self, adapter)
    acceptance = result.get("acceptance") or {}
    accepted = (result.get("status") == "executed"
                and acceptance.get("present") and acceptance.get("passed"))
    if not accepted:
        try:
            runtime_env.release_proc_mounts(self.root, log=print)
        except Exception as exc:  # noqa: BLE001
            print("[tew818-final] release_proc_mounts failed:", exc, flush=True)
    return result


AdapterExecutor.run = _run_with_proc_mounts


ROOTFS = "/home/vboxuser/tew818-run-rootfs"
REPORTS = "/home/vboxuser/tew818-dynamic-reports"
BINARY = ROOTFS + "/usr/sbin/httpd"
STAGED = "/tmp/tew818-staged.json"
ADAPTER = "/tmp/tew818-accepted-adapter.json"
OUT = Path("/tmp/tew818-final-result.json")
SUMMARY = Path("/tmp/tew818-final-summary.json")

started = time.time()
adapter = json.loads(Path(ADAPTER).read_text(encoding="utf-8-sig"))
staged = json.loads(Path(STAGED).read_text(encoding="utf-8-sig"))

static_rows = []
for p in sorted(Path(REPORTS).glob("*/report.json")):
    d = json.loads(p.read_text(encoding="utf-8-sig"))
    keep = d.get("keep") or {}
    static_rows.append({
        "folder": p.parent.name,
        "function": d.get("function"),
        "address": d.get("address"),
        "analysis_status": d.get("analysis_status"),
        "decision": keep.get("decision"),
        "dynamic_queue": len(d.get("dynamic_queue") or []),
        "endpoints": [
            {"endpoint": m.get("endpoint"), "method": m.get("method"),
             "handler_address": m.get("handler_address"),
             "hop_count": (m.get("evidence") or {}).get("hop_count")}
            for m in (d.get("endpoints") or [])
            if isinstance(m, dict)],
    })

summary = {
    "schema": "mango-tew818-final-fulltest/1",
    "target": "TRENDnet TEW-818DRU",
    "firmware_version": "1.0.14.6",
    "rootfs": ROOTFS,
    "reports": REPORTS,
    "binary": BINARY,
    "arch": "armel",
    "static_reused": True,
    "static_reports_count": len(static_rows),
    "static_decisions": dict(Counter(r.get("decision") for r in static_rows)),
    "static_dynamic_queue_total": sum(r.get("dynamic_queue", 0) for r in static_rows),
    "static_summary_source": "full-static-v2 (fresh multi_scanner + full Study on 181 candidates)",
    "adapter_reused": True,
    "adapter_source": "host fresh discovery proposal + runtime NVRAM compatibility validation",
    "fresh_discovery_performed": True,
    "llm_calls_in_this_run": 0,
    "support_profile_enabled": False,
    "runtime_profiles_enabled": False,
    "coverage_feedback_enabled": True,
    "init_runtime_probe_enabled": False,
    "runtime_assisted": True,
    "runtime_assistance_note": (
        "TEW818 rootfs has no /dev/nvram kernel driver under qemu-user. "
        "/usr/lib/libnvram.so is replaced by a runtime-compatible flat-file "
        "NVRAM shim that reads /etc/nvram_defaults.txt extracted from the "
        "firmware's own libshared.so router_defaults table (522 defaults), "
        "and br0 is created as a dummy interface at 192.168.10.1/24. "
        "This is runtime-assisted, not strict/runtime-independent."),
}

def unexpected_chat(*_args, **_kwargs):
    raise RuntimeError("unexpected LLM call after adapter reuse")


try:
    print("[tew818-final] static reports:", len(static_rows), flush=True)
    print("[tew818-final] static decisions:", summary["static_decisions"], flush=True)
    print("[tew818-final] dynamic queue rows:", summary["static_dynamic_queue_total"], flush=True)
    result = run_new_firmware_with_repair(
        ROOTFS, REPORTS, BINARY, STAGED, ADAPTER,
        host=None, port=80, arch="armel", timeout=4.0, max_payloads=6,
        auto_endpoint=True, chat=unexpected_chat, max_rounds=1,
        acceptance=adapter.get("acceptance"), repair_max_tokens=3000,
        use_support_profile=False, coverage_feedback=True,
        init_runtime_probe=False, service_identity_gate=False,
        service_identity_record=False, log=print)
    result["final_test"] = summary
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    verdicts = Counter()
    for record in result.get("records") or []:
        for key, value in (record.get("dynamic_verdicts") or {}).items():
            verdicts[key] += int(value or 0)
    summary.update({
        "stage": result.get("stage"),
        "status": result.get("status"),
        "record_count": result.get("record_count"),
        "positive_count": result.get("positive_count"),
        "positive_functions": result.get("positive_functions"),
        "verdict_totals": dict(verdicts),
        "service_restart_count": len(result.get("service_restarts") or []),
        "coverage_feedback": {
            k: result.get("coverage_feedback", {}).get(k)
            for k in ("enabled", "folders_planned", "folders_attempted",
                      "folders_skipped_positive", "positive_functions",
                      "errors", "firmagent_candidates",
                      "firmagent_generations")},
        "elapsed_s": round(time.time() - started, 1),
    })
except Exception as exc:  # noqa: BLE001
    summary["exception"] = f"{type(exc).__name__}: {exc}"
finally:
    summary["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    SUMMARY.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                       encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)

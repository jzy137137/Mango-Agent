import json
from pathlib import Path
from mango.dynamic.repair_loop import AutoRepairLoop
root = "/home/vboxuser/init-runtime-m32-copy"
initial = {
    "name": "missing-mf-dev", "goal": "create /dev/mf_dev and pass acceptance",
    "probe": [{"name": "p"}],
    "actions": [{"name": "start", "steps": [
        {"kind": "start_process", "args": {"argv": ["/bin/sh", "-c", "true"]}}
    ]}],
    "acceptance": [{"kind": "file_exists", "path": "/dev/mf_dev"}],
}
chat_calls = []
def chat(*args, **kwargs):
    chat_calls.append(1)
    raise RuntimeError("LLM should not be called before deterministic intervention")
def probe(wait_for=None, wait_timeout=20.0):
    return {
        "schema": "mango-init-runtime/1", "status": "observed",
        "plan": {"mode": "inittab", "warnings": []}, "steps": [],
        "blockers": [{
            "kind": "missing_path", "resource": "/dev/mf_dev",
            "layer": "device_or_kernel", "tier_hint": "A_or_B",
            "roadblock": "device_file_missing",
            "evidence": "test blocker",
        }],
        "final_runtime": {"processes": [], "listeners": [], "blockers": []},
    }
loop = AutoRepairLoop(
    root, {"facts": {}, "briefing": {}}, initial, chat, max_rounds=4,
    init_runtime_probe=True, init_probe_fn=probe, log=print)
result = loop.run()
summary = {
    "status": result.get("status"), "rounds": result.get("rounds"),
    "chat_calls": len(chat_calls),
    "init_interventions": [entry.get("init_intervention")
                           for entry in result.get("trace") or []
                           if entry.get("init_intervention")],
    "repair_history": result.get("repair_history"),
    "adapter": result.get("adapter"),
}
print("SUMMARY", json.dumps(summary, ensure_ascii=False, indent=2))
Path("/tmp/repair_intervention_summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

import json
from pathlib import Path
from mango.dynamic.repair_loop import AutoRepairLoop
root = "/home/vboxuser/init-runtime-m32-copy"
initial = {
    "name": "missing-mf-dev-real-probe",
    "goal": "create /dev/mf_dev and pass acceptance",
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
loop = AutoRepairLoop(
    root, {"facts": {}, "briefing": {}}, initial, chat, max_rounds=4,
    init_runtime_probe=True, init_probe_settle=30,
    init_probe_max_commands=8, log=print)
result = loop.run()
summary = {
    "status": result.get("status"), "rounds": result.get("rounds"),
    "chat_calls": len(chat_calls),
    "init_interventions": [entry.get("init_intervention")
                           for entry in result.get("trace") or []
                           if entry.get("init_intervention")],
    "init_probe": [entry.get("init_runtime")
                   for entry in result.get("trace") or []
                   if entry.get("init_runtime")],
    "repair_history": result.get("repair_history"),
    "adapter": result.get("adapter"),
}
print("SUMMARY", json.dumps(summary, ensure_ascii=False, indent=2))
Path("/tmp/repair_real_probe_summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

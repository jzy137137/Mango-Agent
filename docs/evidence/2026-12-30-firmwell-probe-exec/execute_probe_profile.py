"""Execute a runtime probe profile through AdapterExecutor (evidence helper)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, "/home/vboxuser/mango-agent")
from mango.dynamic.adapter_executor import AdapterExecutor


rootfs = Path(sys.argv[1])
profile_path = Path(sys.argv[2])
result_path = Path(sys.argv[3])
document = json.loads(profile_path.read_text(encoding="utf-8"))
steps = (document.get("profile") or {}).get("probe_steps") or []
executor = AdapterExecutor(
    rootfs, timeout=10, http_host="192.168.0.50", http_port=80)
result = None
try:
    result = executor.run({"actions": [{
        "name": "runtime_probe_profile", "steps": steps}]})
finally:
    try:
        executor.terminate_children()
    except Exception as exc:                               # noqa: BLE001
        print("terminate_error", repr(exc))
    try:
        executor.cleanup_interfaces()
    except Exception as exc:                               # noqa: BLE001
        print("cleanup_error", repr(exc))
result_path.write_text(
    json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps({
    "status": result.get("status"),
    "elapsed_s": result.get("elapsed_s"),
    "failed_action": result.get("failed_action"),
    "steps": len(steps),
}, ensure_ascii=True, indent=2))

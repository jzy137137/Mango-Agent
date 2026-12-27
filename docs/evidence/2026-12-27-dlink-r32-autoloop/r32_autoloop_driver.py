from pathlib import Path
import json
from mango.dynamic.m32_runtime_auth import M32Harness
from mango.dynamic import auto_loop

rootfs = "/home/vboxuser/cross-fw/dlink-r32/rootfs"
reports = Path("/home/vboxuser/r32-auto-batch/reports")
out = Path("/home/vboxuser/r32-auto-batch/autoloop-results.json")
results = []
with M32Harness(rootfs, host="127.0.0.1", port=80, timeout=8.0, mode_patch=False) as harness:
    for folder in sorted(p for p in reports.iterdir() if p.is_dir() and (p/"report.json").is_file()):
        print("[r32-autoloop]", folder.name, flush=True)
        if "41B470" in folder.name.upper():
            cmd = "echo R32_DYN_OK > /tmp/www3/r32_self_dyn_proof"
            check = "/tmp/www3/r32_self_dyn_proof"
        else:
            cmd = "touch r32_dyn_proof"
            check = "/tmp/www3/r32_dyn_proof"
        res = auto_loop.run_for_folder(
            folder, rootfs=rootfs, host="127.0.0.1", port=80,
            run_dynamic=True,
            dynamic_kwargs={
                "binary": rootfs + "/usr/bin/httpd",
                "arch": "aarch64",
                "external_service": True,
                "max_payloads": 6,
                "timeout": 4.0,
                "cmd": cmd, "check": check, "retry_on_error": False,
            },
            log=print)
        results.append({"folder": folder.name, "function": res.get("function"),
                        "status": res.get("status"), "dynamic_verdicts": res.get("dynamic_verdicts"),
                        "positive_chains": res.get("positive_chains"),
                        "environment": res.get("environment")})
out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(results, ensure_ascii=False)[:2000])
print("R32AUTOLOOP_DONE", sum(1 for x in results if x.get("status")=="positive"), "/", len(results))

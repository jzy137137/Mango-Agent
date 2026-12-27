from pathlib import Path
import json, time, contextlib
from mango.dynamic import auto_loop
from mango.dynamic import m60_scenarios as sc
from mango.dynamic import m60_runtime_keeps as keeps

ROOT = "/home/vboxuser/m60-112-rootfs-extract"
REPORTS = Path("/home/vboxuser/m60-auto-batch/reports")
OUT = Path("/home/vboxuser/m60-auto-batch/autoloop-results.json")

def _save(path):
    return path.read_bytes() if path.exists() else None

def _restore(path, old):
    if old is None:
        try: path.unlink()
        except OSError: pass
    else:
        path.write_bytes(old)

def _pre_start_lists(root):
    reset = root / "tmp" / "csman" / "reset.dat"
    reset.write_bytes(keeps.append_reset_dat_records(reset.read_bytes()))

def _run_auto(folder):
    return auto_loop.run_for_folder(
        folder, rootfs=ROOT, host="192.168.0.1", port=80,
        run_dynamic=True,
        dynamic_kwargs={
            "binary": ROOT + "/usr/bin/httpd", "arch": "aarch64",
            "external_service": True, "use_recipes": True,
            "timeout": 8.0, "max_payloads": 6,
        }, log=print)

results = []
try:
    for folder in sorted(p for p in REPORTS.iterdir() if p.is_dir() and (p/"report.json").is_file()):
        fn = folder.name
        print("[m60-autoloop] ====", fn, flush=True)
        topology = Path(ROOT) / "tmp" / "topology_json"
        if fn.lower() == "sub_4b530":
            old_topo = _save(topology)
            try:
                with sc.M60HarnessSession(ROOT, host="192.168.0.1", port=80,
                                          timeout=8.0, pre_start=_pre_start_lists) as sess:
                    topology.write_text(keeps.topology_json(
                        al_mac=keeps.TOPOLOGY_4D430_AL_MAC,
                        iface=keeps.TOPOLOGY_IFACE_MAC), encoding="utf-8")
                    res = _run_auto(folder)
            finally:
                _restore(topology, old_topo)
                sc.prepare_csman_runtime(Path(ROOT))
        elif fn.lower() == "sub_8a020":
            old_topo = _save(topology)
            try:
                with sc.M60HarnessSession(ROOT, host="192.168.0.1", port=80, timeout=8.0) as sess:
                    topology.write_text(keeps.topology_json(al_mac=keeps.TOPOLOGY_AL_MAC), encoding="utf-8")
                    res = _run_auto(folder)
            finally:
                _restore(topology, old_topo)
        elif fn.lower() == "sub_9af70":
            resolv = Path(ROOT) / "etc" / "resolv.conf"
            old_resolv = _save(resolv)
            try:
                with sc.M60HarnessSession(ROOT, host="192.168.0.1", port=80, timeout=8.0) as sess:
                    time.sleep(0.3)
                    pids = sc._find_qemu_httpd_pids()
                    if not pids: raise RuntimeError("no M60 qemu httpd pid")
                    patch = keeps.patch_mode_value(pids[0], 2, profile=keeps.detect_profile(ROOT))
                    print("[m60-autoloop] mode patch", patch, flush=True)
                    resolv.write_text("nameserver " + "A"*160 + "\n", encoding="utf-8")
                    res = _run_auto(folder)
            finally:
                _restore(resolv, old_resolv)
        else:
            continue
        results.append({"folder": fn, "status": res.get("status"),
                        "function": res.get("function"),
                        "dynamic_verdicts": res.get("dynamic_verdicts"),
                        "positive_chains": res.get("positive_chains"),
                        "environment": res.get("environment")})
        OUT.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        print("[m60-autoloop] result", fn, res.get("status"), res.get("dynamic_verdicts"), flush=True)
finally:
    OUT.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print("M60AUTOLOOP_DONE", sum(1 for x in results if x.get("status")=="positive"), "/", len(results), flush=True)

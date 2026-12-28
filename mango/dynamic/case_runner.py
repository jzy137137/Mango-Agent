"""One-command firmware dynamic case runner.

Usage (inside the Linux VM, from the repository root):

    sudo python3 -m mango.dynamic.case_runner cases/dir816l-206.json
    python3 -m mango.dynamic.case_runner --list

The case JSON holds only paths and a small adapter name.  Firmware-specific
startup details (rcS, csman/mode patch, strace child monitor, DHMAPI auth)
stay inside the existing harnesses/adapters; the user does not pass them.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from mango.dynamic import auto_loop

REPO_ROOT = Path(__file__).resolve().parents[2]
CASES_DIR = REPO_ROOT / "cases"


def _value(value) -> str:
    return os.path.expandvars(str(value).replace("${REPO}", str(REPO_ROOT)))


def _path(value) -> Path:
    path = Path(_value(value)).expanduser()
    return path if path.is_absolute() else (REPO_ROOT / path)


def load_case(case_arg: str) -> tuple[dict, Path]:
    candidate = Path(case_arg)
    if not candidate.is_file():
        name = candidate.name
        candidate = CASES_DIR / (name if name.endswith(".json") else name + ".json")
    if not candidate.is_file():
        raise SystemExit(f"case file not found: {case_arg}")
    candidate = candidate.resolve()
    return json.loads(candidate.read_text(encoding="utf-8")), candidate


def _normal(name) -> str:
    return str(name or "").strip().lower()


def _prepare_reports(case: dict, workdir: Path) -> Path:
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)
    source = _path(case["reports"])
    target = workdir / "reports"
    shutil.copytree(source, target)
    return target


def _run_auto_batch(case: dict, reports: Path, out_path: Path, log=print) -> list[dict]:
    from mango.dynamic import auto_batch
    summary = auto_batch.run_batch(
        reports, rootfs=str(_path(case["rootfs"])),
        binary=str(_path(case["binary"])), truth_path=str(_path(case["truth"])),
        out_path=str(out_path), auto_endpoint=bool(case.get("auto_endpoint")),
        log=log)
    return list(summary.get("records") or [])


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


def _udp_port_listening(port: int) -> bool:
    """Return True when ss reports a local UDP listener on ``port``."""
    try:
        proc = subprocess.run(["ss", "-lun"], capture_output=True, text=True,
                              timeout=2)
    except (OSError, subprocess.SubprocessError):
        return False
    return any(f":{int(port)} " in line for line in proc.stdout.splitlines())


def _boot_dir816l(case: dict, log=print) -> subprocess.Popen:
    script = _path(case.get("boot_script", "${REPO}/cases/dir816l_rcs_boot.sh"))
    env = dict(os.environ)
    env["DIR816L_ROOTFS"] = str(_path(case["rootfs"]))
    log(f"[run_case] starting DIR-816L rcS: {script.name}")
    script_text = script.read_text(encoding="utf-8").replace("\r\n", "\n")
    fd, script_path = tempfile.mkstemp(prefix="mango-dir816l-boot-", suffix=".sh")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(script_text)
    proc = subprocess.Popen(
        ["bash", script_path], env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True)
    try:
        # rcS/UPnP can be slow after a long test run; wait for TCP listeners
        # and the UDP SSDP listener.  On failure, kill the whole boot process
        # group so a still-running rcS cannot later contaminate the next case.
        deadline = time.monotonic() + 360
        while time.monotonic() < deadline:
            if (_port_open("192.168.0.1", 80)
                    and _port_open("192.168.0.1", 49152)
                    and _udp_port_listening(1900)):
                # The rcS startup opens TCP listeners before the GENA/UPnP
                # worker and SSDP marker handler are fully ready.  The first
                # ssdpcgi_main M-SEARCH otherwise gets no response (then the
                # generic fallback is a 404).  Wait for the actual UPnP UDP
                # listener, then let the handler settle.
                time.sleep(60)
                return proc
            if proc.poll() is not None:
                break
            time.sleep(1)
        raise RuntimeError(
            f"DIR-816L rcS listeners 80/49152 + UDP 1900 did not appear "
            f"(rcS rc={proc.poll()})")
    except Exception:
        _stop_dir816l(log=log, proc=proc)
        raise


def _stop_dir816l(log=print, proc=None) -> None:
    """Kill the boot script and lingering MIPS binfmt processes."""
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:                                     # noqa: BLE001
            pass
        log("[run_case] stopped DIR-816L boot process group")
    # rcS daemonizes helpers into their own sessions; the big-endian
    # mips-binfmt interpreter is only used by this case, so clear all of its
    # remaining processes before the next firmware binds port 80.
    pattern = r"mips-binfmt-P"
    proc = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True)
    pids = [int(x) for x in proc.stdout.split() if x.isdigit()]
    for pid in pids:
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    if pids:
        log("[run_case] stopped DIR-816L rcS processes")


def _run_dir816l_rcs(case: dict, reports: Path, out_path: Path, log=print) -> list[dict]:
    boot_proc = None
    try:
        boot_proc = _boot_dir816l(case, log=log)
        return _run_auto_batch(case, reports, out_path, log=log)
    finally:
        _stop_dir816l(log=log, proc=boot_proc)


def _run_m32_like(case: dict, reports: Path, out_path: Path, log=print) -> list[dict]:
    from mango.dynamic.m32_runtime_auth import M32Harness
    rootfs = str(_path(case["rootfs"]))
    binary = str(_path(case["binary"]))
    host = str(case.get("host", "127.0.0.1"))
    rules = case.get("cmd_rules") or []
    results = []
    with M32Harness(rootfs, host=host, port=80, timeout=8.0,
                    mode_patch=False) as _harness:
        for folder in sorted(p for p in reports.iterdir()
                             if p.is_dir() and (p / "report.json").is_file()):
            cmd = str(case.get("default_cmd") or "touch dlink_dyn_proof")
            check = str(case.get("default_check") or "/tmp/www3/dlink_dyn_proof")
            for rule in rules:
                if str(rule.get("match") or "").lower() in folder.name.lower():
                    cmd = str(rule["cmd"])
                    check = str(rule["check"])
                    break
            print(f"[run_case] {folder.name}", flush=True)
            res = auto_loop.run_for_folder(
                folder, rootfs=rootfs, host=host, port=80,
                run_dynamic=True,
                dynamic_kwargs={
                    "binary": binary, "arch": "aarch64",
                    "external_service": True, "max_payloads": 6,
                    "timeout": 4.0, "cmd": cmd, "check": check,
                    "retry_on_error": False,
                }, log=log)
            function = folder.name
            if res.get("positive_chains"):
                function = res["positive_chains"][0].get("function") or function
            results.append({"folder": folder.name, "function": function,
                            "status": res.get("status")})
    return results


def _save(path: Path):
    return path.read_bytes() if path.exists() else None


def _restore(path: Path, old) -> None:
    if old is None:
        try:
            path.unlink()
        except OSError:
            pass
    else:
        path.write_bytes(old)


def _run_m60(case: dict, reports: Path, out_path: Path, log=print) -> list[dict]:
    from mango.dynamic import m60_scenarios as sc
    from mango.dynamic import m60_runtime_keeps as keeps
    rootfs = str(_path(case["rootfs"]))
    root = Path(rootfs).resolve()
    binary = str(_path(case["binary"]))
    topology = root / "tmp" / "topology_json"
    results = []

    def pre_start_lists(root_: Path) -> None:
        reset = root_ / "tmp" / "csman" / "reset.dat"
        reset.write_bytes(keeps.append_reset_dat_records(reset.read_bytes()))

    def run_auto(folder: Path):
        return auto_loop.run_for_folder(
            folder, rootfs=rootfs, host="192.168.0.1", port=80,
            run_dynamic=True,
            dynamic_kwargs={
                "binary": binary, "arch": "aarch64",
                "external_service": True, "use_recipes": True,
                "timeout": 8.0, "max_payloads": 6,
            }, log=log)

    for folder in sorted(p for p in reports.iterdir()
                         if p.is_dir() and (p / "report.json").is_file()):
        print(f"[run_case] {folder.name}", flush=True)
        name = folder.name.lower()
        if name == "sub_4b530":
            old_topo = _save(topology)
            try:
                with sc.M60HarnessSession(
                        rootfs, host="192.168.0.1", port=80,
                        timeout=8.0, pre_start=pre_start_lists) as _sess:
                    topology.write_text(keeps.topology_json(
                        al_mac=keeps.TOPOLOGY_4D430_AL_MAC,
                        iface=keeps.TOPOLOGY_IFACE_MAC), encoding="utf-8")
                    res = run_auto(folder)
            finally:
                _restore(topology, old_topo)
                sc.prepare_csman_runtime(root)
        elif name == "sub_8a020":
            old_topo = _save(topology)
            try:
                with sc.M60HarnessSession(
                        rootfs, host="192.168.0.1", port=80,
                        timeout=8.0) as _sess:
                    topology.write_text(
                        keeps.topology_json(al_mac=keeps.TOPOLOGY_AL_MAC),
                        encoding="utf-8")
                    res = run_auto(folder)
            finally:
                _restore(topology, old_topo)
        elif name == "sub_9af70":
            resolv = root / "etc" / "resolv.conf"
            old_resolv = _save(resolv)
            try:
                with sc.M60HarnessSession(
                        rootfs, host="192.168.0.1", port=80,
                        timeout=8.0) as _sess:
                    time.sleep(0.3)
                    pids = sc._find_qemu_httpd_pids()
                    if not pids:
                        raise RuntimeError("no M60 qemu httpd pid")
                    keeps.patch_mode_value(pids[0], 2,
                                           profile=keeps.detect_profile(root))
                    resolv.write_text(
                        "nameserver " + "A" * 160 + "\n", encoding="utf-8")
                    res = run_auto(folder)
            finally:
                _restore(resolv, old_resolv)
        else:
            continue
        function = folder.name
        if res.get("positive_chains"):
            function = res["positive_chains"][0].get("function") or function
        results.append({"folder": folder.name, "function": function,
                        "status": res.get("status")})
    return results


def _run_extras(case: dict, log=print) -> list[dict]:
    from mango.dynamic import dir615c2_runtime, m32_runtime_auth
    records = []
    for extra in case.get("extras") or []:
        kind = str(extra.get("kind") or "")
        rootfs = str(_path(case["rootfs"]))
        if kind == "dir615c2_cve":
            result = dir615c2_runtime.run_cve_2021_37388(
                rootfs, host="127.0.0.1", port=80, timeout=8.0,
                length=int(extra.get("length") or 201), log=log)
        elif kind == "m32_auth":
            result = m32_runtime_auth.run_scenario(
                rootfs, host="192.168.0.1", port=80, timeout=8.0, log=log)
        else:
            raise ValueError(f"unsupported extra scenario: {kind}")
        records.append({
            "function": result.get("function") or extra.get("function"),
            "status": "positive" if result.get("passed") else "no_positive",
            "method": "scenario",
        })
        log(f"[run_case] extra scenario {kind}: passed={bool(result.get('passed'))}")
    return records


def _score(truth_path: Path, records: list[dict]) -> dict:
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    names = {_normal(n) for n in (truth.get("functions") or {})}
    by_name = {}
    for record in records:
        key = _normal(record.get("function") or record.get("folder"))
        if key and record.get("status") in ("positive", "no_positive"):
            by_name[key] = record
    tested = {name for name in names if name in by_name}
    positives = {name for name in tested
                 if by_name[name].get("status") == "positive"}
    return {
        "old_positive": len(names),
        "truth_tested": len(tested),
        "positive_functions": sorted(positives),
        "missing": sorted(tested - positives),
        "truth_untested": sorted(names - tested),
        "tool_only": sorted(set(by_name) - names),
        "recall_on_tested_truth": (round(len(positives) / len(tested), 4)
                                   if tested else None),
    }


def run_case(case: dict, workdir: Path | None = None, log=print) -> dict:
    case_id = str(case.get("id") or case.get("name") or "case")
    workdir = workdir or (REPO_ROOT / "runs" / "case-runs" / case_id)
    workdir.mkdir(parents=True, exist_ok=True)
    reports = _prepare_reports(case, workdir)
    out_path = workdir / "auto-batch-summary.json"
    log(f"[run_case] {case.get('name', case_id)}")
    started = time.monotonic()
    adapter = str(case.get("adapter") or "auto_batch")
    if adapter == "auto_batch":
        records = _run_auto_batch(case, reports, out_path, log=log)
    elif adapter == "dir816l_rcs":
        records = _run_dir816l_rcs(case, reports, out_path, log=log)
    elif adapter == "m32_like":
        records = _run_m32_like(case, reports, out_path, log=log)
    elif adapter == "m60_harness":
        records = _run_m60(case, reports, out_path, log=log)
    else:
        raise ValueError(f"unsupported case adapter: {adapter}")
    records.extend(_run_extras(case, log=log))
    metrics = _score(_path(case["truth"]), records)
    result = {
        "schema": "mango-case-run/1",
        "id": case_id,
        "name": case.get("name") or case_id,
        "adapter": adapter,
        "records": records,
        **metrics,
        "elapsed_s": round(time.monotonic() - started, 1),
    }
    result_path = workdir / "case-result.json"
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    positive = len(metrics["positive_functions"])
    tested = metrics["truth_tested"]
    recall = metrics["recall_on_tested_truth"]
    print("=" * 64)
    print(f"固件: {result['name']}")
    print(f"旧正例: {metrics['old_positive']}  实测正例: {positive}  "
          f"已测 truth: {tested}")
    print(f"已测口径召回率: {recall * 100:.1f}%" if recall is not None else "已测口径召回率: N/A")
    print("漏报: " + (", ".join(metrics["missing"]) or "无"))
    print("未测 truth: " + (", ".join(metrics["truth_untested"]) or "无"))
    print(f"耗时: {result['elapsed_s']}s")
    print(f"结果: {result_path}")
    print("=" * 64)
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", help="case JSON (or case id)")
    parser.add_argument("--list", action="store_true", help="list cases")
    parser.add_argument("--workdir", help="override run/work directory")
    args = parser.parse_args(argv)
    if args.list or not args.case:
        for path in sorted(CASES_DIR.glob("*.json")):
            case = json.loads(path.read_text(encoding="utf-8"))
            print(f"{path.stem:24s}  {case.get('adapter', 'auto_batch'):12s}  "
                  f"{case.get('name', '')}")
        return 0
    if os.geteuid() != 0:
        print("提示: 动态验证需要 root；请用 sudo python3 -m ...", file=sys.stderr)
        return 2
    case, case_path = load_case(args.case)
    run_case(case, Path(args.workdir) if args.workdir else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

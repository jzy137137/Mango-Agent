"""Single-command automatic dynamic closed loop.

Environment prerequisites (host address, proc/sys, stale port owner, cfmd and
nvram preload) are started before either the initial dynamic pass or the
coverage-feedback mutation pass; a combined result is written to
``auto-loop.json``.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path

from mango.dynamic import dynamic_coverage_feedback, runtime_env
from mango.dynamic.request_oracle import classify_attempt
from mango.observation import support_profiles

SCHEMA = "mango-auto-loop/1"
POSITIVE_VERDICTS = ("dynamic_crash", "dynamic_confirmed")
COMMON_BINARIES = ("bin/httpd", "sbin/httpd", "usr/sbin/httpd", "usr/bin/httpd",
                   "usr/sbin/lighttpd", "usr/sbin/goahead", "bin/webs", "bin/lighttpd")


def infer_binary(rootfs) -> str | None:
    """Pick the target HTTP service binary from common rootfs locations."""
    root = Path(rootfs)
    for rel in COMMON_BINARIES:
        path = root / rel
        if path.is_file():
            return str(path)
    return None


def parse_exec_ranges(readelf_text: str) -> str | None:
    ranges = []
    for line in str(readelf_text or "").splitlines():
        parts = line.split()
        if len(parts) < 8 or parts[0] != "LOAD":
            continue
        flags = " ".join(parts[6:-1])
        if "E" not in flags:
            continue
        try:
            vaddr = int(parts[2], 16)
            memsz = int(parts[5], 16)
        except (ValueError, IndexError):
            continue
        if memsz:
            ranges.append(f"0x{vaddr:x}..0x{vaddr + memsz - 1:x}")
    return ",".join(ranges) or None


def infer_dfilter(binary: str | None) -> str | None:
    if not binary or not Path(binary).is_file():
        return None
    try:
        out = subprocess.run(["readelf", "-lW", str(binary)],
                             capture_output=True, text=True, timeout=10)
    except Exception:                                      # noqa: BLE001
        return None
    return parse_exec_ranges(out.stdout or "")


def _positive_from_dynamic(dynamic: dict) -> list[dict]:
    out = []
    for row in dynamic.get("results") or []:
        if row.get("verdict") in POSITIVE_VERDICTS:
            out.append({"chain_index": row.get("chain_index"),
                        "function": row.get("function"),
                        "verdict": row.get("verdict")})
    return out


def _merge_positive(a: list[dict], b: list[dict]) -> list[dict]:
    out: list[dict] = []
    seen = set()
    for item in list(a) + list(b):
        key = (item.get("chain_index"), item.get("function"))
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def oracle_for_dynamic(dynamic: dict, reachability: dict,
                       coverage: dict | None = None) -> list[dict]:
    """Classify each dynamic chain by merging its last response with gdb hits."""
    reach_by_index = {
        c.get("chain_index"): c for c in reachability.get("chains") or []
        if isinstance(c, dict)}
    coverage_by_index = {
        c.get("chain_index"): c for c in (coverage or {}).get("chains") or []
        if isinstance(c, dict)}
    out = []
    for row in dynamic.get("results") or []:
        chain = reach_by_index.get(row.get("chain_index")) or {}
        summary = chain.get("summary") or {}
        result = {}
        rows = row.get("rows") or []
        if rows and isinstance(rows[-1], dict):
            result = rows[-1].get("result") or {}
        attempt = {"resp": result.get("resp") or "",
                   "signal": result.get("signal") or "",
                   "http_status": None}
        if row.get("verdict") in POSITIVE_VERDICTS:
            attempt["crash"] = True
        classified = classify_attempt(attempt, summary)
        extra = coverage_by_index.get(row.get("chain_index")) or {}
        out.append({"chain_index": row.get("chain_index"),
                    "function": row.get("function"),
                    "input_dependency": extra.get("input_dependency"),
                    "path_priority": extra.get("priority"),
                    **classified})
    return out


def ensure_endpoint_for_folder(folder, *, rootfs, binary, arch=None, host=None,
                               port=80, bootstrap_path=None, timeout=4.0,
                               limit=40, log=print) -> dict:
    """Discover and apply a confirmed handler URL when the report has none."""
    from mango.dynamic import endpoint_discovery, poc_build
    folder = Path(folder)
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    function = str(report.get("function") or "")
    address = report.get("address")
    if poc_build.endpoint_for(report.get("endpoints") or [], function, address):
        return {"needed": False, "confirmed": []}
    extra = [m.get("endpoint") for m in (report.get("endpoints") or [])
             if isinstance(m, dict) and m.get("endpoint")]
    pool = endpoint_discovery.endpoint_pool(rootfs, extra=extra)
    candidates = endpoint_discovery.candidate_paths(function, pool, limit=limit)
    if not candidates:
        return {"needed": True, "candidates": 0, "confirmed": []}
    out = endpoint_discovery.discover_for_folder(
        folder, candidates, binary=binary, rootfs=rootfs, arch=arch,
        host=host, port=int(port), bootstrap_path=bootstrap_path,
        timeout=float(timeout or 4.0), write=True, apply=True,
        stop_on_first=True, log=log)
    return {"needed": True, "candidates": len(candidates),
            "confirmed": out.get("confirmed") or []}


def _dynamic_needs_env_retry(document: dict) -> bool:
    """True for env_broken or the no-listener variants dynamic.json records."""
    if not isinstance(document, dict):
        return False
    if document.get("env_broken"):
        return True
    if str((document.get("control") or {}).get("status") or "") == "no-listener":
        return True
    for result in document.get("results") or []:
        for row in result.get("rows") or []:
            if str((row.get("result") or {}).get("status") or "") == "no-listener":
                return True
    return False


def run_for_folder(folder, *, rootfs: str | None = None,
                   dfilter: str | None = None, only: str | None = None,
                   max_length: int = 16384, max_rounds: int = 4,
                   run_dynamic: bool = False, host: str | None = None,
                   port: int | None = None, log=print,
                   dynamic_kwargs: dict | None = None,
                   probe_reachability: bool = False,
                   reachability_max_rows: int | None = 1,
                   sink_categories=None, auto_endpoint: bool = False,
                   knowledge_path: str | None = None,
                   use_support_profile: bool = True) -> dict:
    folder = Path(folder)
    dynamic_path = folder / "dynamic.json"
    dkw = dict(dynamic_kwargs or {})
    existing = {}
    if dynamic_path.is_file():
        existing = json.loads(dynamic_path.read_text(encoding="utf-8"))
    m = existing.get("measurements") or {}
    rootfs = str(rootfs or dkw.get("rootfs") or m.get("rootfs") or "")
    if not rootfs:
        # Last resort: derive from the report's binary path.
        try:
            report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(Path(str(report.get("binary") or "")))
            rootfs = str(located or "")
        except Exception:                                  # noqa: BLE001
            rootfs = ""
    if not rootfs:
        raise ValueError("auto-loop 需要 rootfs（参数 / dynamic.json measurements / report）")
    if use_support_profile:
        profile, _profile_reason = support_profiles.match_profile(
            rootfs, binary=dkw.get("binary"))
    else:
        profile, _profile_reason = None, "disabled by caller"
    service = (profile or {}).get("service") or {}
    defaults = (profile or {}).get("dynamic_defaults") or {}
    if profile:
        if not dkw.get("arch") and profile.get("arch"):
            dkw["arch"] = profile["arch"]
        if not dkw.get("bootstrap_path") and service.get("bootstrap"):
            dkw["bootstrap_path"] = service["bootstrap"]
        if not dkw.get("binary") and service.get("binary"):
            candidate = Path(rootfs) / str(service["binary"]).lstrip("/")
            if candidate.is_file():
                dkw["binary"] = str(candidate)
    host = str(host or dkw.get("host") or m.get("host")
               or service.get("host") or "127.0.0.1")
    port = int(port or dkw.get("port") or m.get("port")
               or service.get("port") or 80)
    if dfilter is None and defaults.get("dfilter"):
        dfilter = defaults["dfilter"]
    if sink_categories is None and defaults.get("sink_categories"):
        sink_categories = tuple(defaults["sink_categories"])
    if dfilter is None:
        dfilter = infer_dfilter(dkw.get("binary") or infer_binary(rootfs))
    for key in ("timeout", "one_shot", "max_payloads", "auth",
                "use_recipes", "external_service", "multicast_interface",
                "child_signal_monitor"):
        if key in defaults and key not in dkw:
            dkw[key] = defaults[key]

    env_event: dict = {}
    env_event["profile"] = profile.get("name") if profile else None
    env_event["support_profile_enabled"] = bool(use_support_profile)
    if dfilter:
        env_event["dfilter"] = dfilter
    cfmd_proc = None
    previous_qemu_env = os.environ.get("QEMU_SET_ENV")
    dynamic_result = None
    try:
        if host not in ("127.0.0.1", "localhost"):
            env_event["host_address_changed"] = runtime_env.ensure_host_address(
                host, log=log)
            if dkw.get("use_recipes") and str(host).startswith("192.168.0."):
                env_event["multicast_route_changed"] = (
                    runtime_env.ensure_multicast_route("br0", log=log))
        runtime_env.ensure_proc_mounts(rootfs, log=log)
        if port and not dkw.get("external_service"):
            env_event["stale_qemu_httpd_pids"] = runtime_env.clear_stale_qemu_httpd(
                port, log=log)
        reqs = runtime_env.detect_requirements(rootfs)
        env_event["requirements"] = [r.get("id") for r in reqs]
        env = runtime_env.qemu_env(rootfs)
        if env.get("QEMU_SET_ENV"):
            os.environ["QEMU_SET_ENV"] = env["QEMU_SET_ENV"]
        cfmd_req = next((r for r in reqs if r.get("id") == "cfmd"), None)
        if cfmd_req and cfmd_req.get("preload"):
            socket_path = Path(rootfs) / str(
                cfmd_req.get("wait_socket") or "/var/cfm_socket").lstrip("/")
            if (dkw.get("external_service")
                    and runtime_env._is_socket(socket_path)):
                # The accepted adapter already owns cfmd.  Unlinking its
                # socket and starting a second cfmd per report used to make
                # the adapter-restart path fail with "socket did not appear".
                env_event["cfmd_skipped_external_service"] = True
            else:
                cfmd_proc, _cfmd_log = runtime_env.start_cfmd(rootfs, log=log)
                env_event["cfmd_started"] = bool(cfmd_proc)
        elif cfmd_req:
            env_event["cfmd_skipped_no_preload"] = True
        if auto_endpoint:
            try:
                discovered = ensure_endpoint_for_folder(
                    folder, rootfs=rootfs, binary=dkw.get("binary") or infer_binary(rootfs),
                    arch=dkw.get("arch"), host=host, port=port,
                    bootstrap_path=dkw.get("bootstrap_path"),
                    timeout=float(dkw.get("timeout") or 4.0),
                    limit=40, log=log)
                env_event["endpoint_discovery"] = discovered
            except Exception as exc:                       # noqa: BLE001
                env_event["endpoint_discovery_error"] = f"{type(exc).__name__}: {exc}"

        if run_dynamic or not dynamic_path.is_file():
            from mango.dynamic import dynamic_runner
            kwargs = dkw
            if ((not kwargs.get("cmd") or not kwargs.get("check"))
                    and not kwargs.get("use_recipes")):
                report_name = folder.name
                if (folder / "report.json").is_file():
                    try:
                        report_name = json.loads(
                            (folder / "report.json").read_text(
                                encoding="utf-8")).get("function") or report_name
                    except Exception:                       # noqa: BLE001
                        pass
                safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(report_name))[:60]
                marker = f"/tmp/mango_auto_{safe}"
                if not kwargs.get("cmd"):
                    kwargs["cmd"] = f"touch {marker}"
                if not kwargs.get("check"):
                    kwargs["check"] = marker
            if not kwargs.get("binary"):
                report = {}
                if (folder / "report.json").is_file():
                    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
                binary = report.get("binary") or report.get("binary_path")
                if not binary:
                    binary = infer_binary(rootfs)
                if binary:
                    kwargs["binary"] = binary
                    env_event["inferred_binary"] = binary
            kwargs.setdefault("rootfs", rootfs)
            kwargs.setdefault("host", host)
            kwargs.setdefault("port", port)
            if only:
                kwargs.setdefault("only", only)
            # Carry forward recorded measurement settings unless overridden.
            for key in ("arch", "bootstrap_path", "timeout", "one_shot",
                        "max_payloads", "cmd", "check", "auth"):
                if key in m and key not in kwargs:
                    kwargs[key] = m[key]
            dynamic_result = dynamic_runner.run_for_folder(folder, **kwargs)
            retries = 0
            try:
                first_document = json.loads(
                    dynamic_path.read_text(encoding="utf-8"))
                first_broken = _dynamic_needs_env_retry(first_document)
                first_positive = _positive_from_dynamic(first_document)
            except Exception:                               # noqa: BLE001
                first_broken = False
                first_positive = []
            env_event["env_broken_initial"] = bool(first_broken)
            # A first pass that already produced a crash/confirmed chain must
            # not be overwritten by a no-listener retry.  The later chain may
            # have hit an already-dead service; that does not erase the target
            # crash that killed it.
            broken = bool(first_broken and not first_positive)
            while broken and retries < 1:
                retries += 1
                log("[auto-loop] env_broken/no-listener; clearing stale port and retrying dynamic once")
                time.sleep(1.0)
                try:
                    if not dkw.get("external_service"):
                        runtime_env.clear_stale_qemu_httpd(port)
                except Exception:                           # noqa: BLE001
                    pass
                dynamic_result = dynamic_runner.run_for_folder(folder, **kwargs)
                try:
                    broken = _dynamic_needs_env_retry(json.loads(
                        dynamic_path.read_text(encoding="utf-8")))
                except Exception:                           # noqa: BLE001
                    broken = False
            env_event["env_retries"] = retries
            if broken:
                env_event["env_broken_after_retry"] = True

        dynamic = json.loads(dynamic_path.read_text(encoding="utf-8"))
        dynamic_positive = _positive_from_dynamic(dynamic)
        if dkw.get("external_service"):
            coverage = {"schema": dynamic_coverage_feedback.SCHEMA,
                        "function": dynamic.get("function"), "chains": [],
                        "positive_chains": [], "input_dependent_chains": [],
                        "skipped": "external_service"}
        else:
            coverage_kwargs = dict(
                only=only, max_length=max_length, max_rounds=max_rounds,
                dfilter=dfilter, include_known_positive=True, prioritize=True, log=log)
            if sink_categories is not None:
                coverage_kwargs["sink_categories"] = tuple(sink_categories)
            knowledge = None
            if knowledge_path:
                from mango.dynamic.repair_knowledge import RepairKnowledge
                knowledge = RepairKnowledge(knowledge_path)
                coverage_kwargs["knowledge"] = knowledge
            coverage = dynamic_coverage_feedback.run_for_folder(folder, **coverage_kwargs)
            if knowledge is not None:
                from mango.dynamic import mutation_knowledge
                mutation_knowledge.record_feedback(knowledge, coverage)
                knowledge.save()
    finally:
        if cfmd_proc is not None:
            runtime_env.stop_process(cfmd_proc)
        if previous_qemu_env is None:
            os.environ.pop("QEMU_SET_ENV", None)
        else:
            os.environ["QEMU_SET_ENV"] = previous_qemu_env

    positive = _merge_positive(
        dynamic_positive, coverage.get("positive_chains") or [])
    oracle = []
    reachability = None
    reachability_error = None
    if probe_reachability and not positive:
        try:
            from mango.dynamic import dynamic_reachability
            reachability = dynamic_reachability.run_for_folder(
                folder, only=only, verdicts=("dynamic_no_crash", "dynamic_unverified"),
                max_rows_per_chain=reachability_max_rows, log=log)
            oracle = oracle_for_dynamic(dynamic, reachability, coverage)
        except Exception as exc:                           # noqa: BLE001
            reachability_error = f"{type(exc).__name__}: {exc}"
    result = {
        "schema": SCHEMA,
        "folder": str(folder),
        "function": coverage.get("function") or dynamic.get("function"),
        "status": "positive" if positive else "no_positive",
        "positive_chains": positive,
        "dynamic_verdicts": dynamic.get("verdicts") or {},
        "dynamic_positive_chains": dynamic_positive,
        "dynamic_ran": bool(dynamic_result is not None),
        "environment": env_event,
        "coverage_feedback": coverage,
        "oracle": oracle,
        "reachability_error": reachability_error,
        "reachability": ({"counts": reachability.get("counts")}
                         if isinstance(reachability, dict) else None),
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    (folder / "auto-loop.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Mango single-command auto loop")
    p.add_argument("folder")
    p.add_argument("--rootfs")
    p.add_argument("--dfilter")
    p.add_argument("--only")
    p.add_argument("--max-length", type=int, default=16384)
    p.add_argument("--max-rounds", type=int, default=4)
    p.add_argument("--run-dynamic", action="store_true")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.add_argument("--arch")
    p.add_argument("--bootstrap")
    p.add_argument("--timeout", type=float)
    p.add_argument("--one-shot", action="store_true")
    p.add_argument("--max-payloads", type=int)
    p.add_argument("--cmd")
    p.add_argument("--check")
    p.add_argument("--binary")
    p.add_argument("--reachability", action="store_true")
    p.add_argument("--reachability-max-rows", type=int, default=1)
    p.add_argument("--sink-categories",
                   help="comma-separated coverage-feedback sink categories (default bof)")
    p.add_argument("--auto-endpoint", action="store_true")
    p.add_argument("--mutation-knowledge",
                   help="persistent RepairKnowledge JSON for mutation strategies")
    p.add_argument("--use-recipes", action="store_true")
    p.add_argument("--external-service", action="store_true")
    p.add_argument("--capture-log",
                   help="capture service stdout/stderr to this host path")
    p.add_argument("--multicast-interface")
    p.add_argument("--child-signal-monitor", action="store_true")
    args = p.parse_args(argv)
    dkw = {}
    for kn, an in (("arch", "arch"), ("bootstrap_path", "bootstrap"),
                   ("timeout", "timeout"), ("max_payloads", "max_payloads"),
                   ("cmd", "cmd"), ("check", "check"), ("binary", "binary")):
        value = getattr(args, an)
        if value is not None:
            dkw[kn] = value
    if args.one_shot:
        dkw["one_shot"] = True
    if args.use_recipes:
        dkw["use_recipes"] = True
    if args.external_service:
        dkw["external_service"] = True
    if args.capture_log:
        dkw["capture_log"] = args.capture_log
    if args.multicast_interface:
        dkw["multicast_interface"] = args.multicast_interface
    if args.child_signal_monitor:
        dkw["child_signal_monitor"] = True
    sink_categories = None
    if args.sink_categories:
        sink_categories = tuple(x.strip() for x in args.sink_categories.split(",")
                                if x.strip())
    result = run_for_folder(
        args.folder, rootfs=args.rootfs, dfilter=args.dfilter, only=args.only,
        max_length=args.max_length, max_rounds=args.max_rounds,
        run_dynamic=args.run_dynamic, host=args.host, port=args.port,
        dynamic_kwargs=dkw, probe_reachability=args.reachability,
        reachability_max_rows=args.reachability_max_rows,
        sink_categories=sink_categories, auto_endpoint=args.auto_endpoint,
        knowledge_path=args.mutation_knowledge)
    print(json.dumps({"status": result["status"],
                      "positive_chains": result["positive_chains"],
                      "dynamic_verdicts": result.get("dynamic_verdicts"),
                      "folder": result["folder"]}, ensure_ascii=False))
    return 0 if result["status"] == "positive" else 2


if __name__ == "__main__":
    raise SystemExit(main())

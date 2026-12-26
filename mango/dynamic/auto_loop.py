"""Single-command automatic dynamic follow-up loop.

Starts runtime prerequisites (host/br0, cfmd/nvram preload), runs the
coverage-feedback mutation pass, and writes an auditable ``auto-loop.json``.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from mango.dynamic import dynamic_coverage_feedback, runtime_env

SCHEMA = "mango-auto-loop/1"


def run_for_folder(folder, *, rootfs: str | None = None,
                   dfilter: str | None = None, only: str | None = None,
                   max_length: int = 16384, max_rounds: int = 4,
                   run_dynamic: bool = False, log=print,
                   dynamic_kwargs: dict | None = None) -> dict:
    folder = Path(folder)
    dynamic_path = folder / "dynamic.json"
    if run_dynamic or not dynamic_path.is_file():
        from mango.dynamic import dynamic_runner
        kwargs = dict(dynamic_kwargs or {})
        if rootfs:
            kwargs.setdefault("rootfs", rootfs)
        if only:
            kwargs.setdefault("only", only)
        dynamic_runner.run_for_folder(folder, **kwargs)
    dynamic = json.loads(dynamic_path.read_text(encoding="utf-8"))
    m = dynamic.get("measurements") or {}
    rootfs = str(rootfs or m.get("rootfs") or "")
    if not rootfs:
        raise ValueError("auto-loop 需要 dynamic.json.measurements.rootfs 或 --rootfs")
    host = str(m.get("host") or "127.0.0.1")
    port = int(m.get("port") or 80)

    env_event: dict = {}
    cfmd_proc = None
    previous_qemu_env = os.environ.get("QEMU_SET_ENV")
    started_env = False
    try:
        if host not in ("127.0.0.1", "localhost"):
            env_event["host_address_changed"] = runtime_env.ensure_host_address(host, log=log)
        runtime_env.ensure_proc_mounts(rootfs, log=log)
        if port:
            env_event["stale_qemu_httpd_pids"] = runtime_env.clear_stale_qemu_httpd(
                port, log=log)
        reqs = runtime_env.detect_requirements(rootfs)
        env = runtime_env.qemu_env(rootfs)
        if env.get("QEMU_SET_ENV"):
            os.environ["QEMU_SET_ENV"] = env["QEMU_SET_ENV"]
        if any(r.get("id") == "cfmd" for r in reqs):
            cfmd_proc, _cfmd_log = runtime_env.start_cfmd(rootfs, log=log)
            env_event["cfmd_started"] = bool(cfmd_proc)
        started_env = True
        coverage = dynamic_coverage_feedback.run_for_folder(
            folder, only=only, max_length=max_length, max_rounds=max_rounds,
            dfilter=dfilter, include_known_positive=True, log=log)
    finally:
        if cfmd_proc is not None:
            runtime_env.stop_process(cfmd_proc)
        if previous_qemu_env is None:
            os.environ.pop("QEMU_SET_ENV", None)
        else:
            os.environ["QEMU_SET_ENV"] = previous_qemu_env

    positive = coverage.get("positive_chains") or []
    result = {
        "schema": SCHEMA,
        "folder": str(folder),
        "function": coverage.get("function"),
        "status": "positive" if positive else "no_positive",
        "positive_chains": positive,
        "environment": env_event,
        "coverage_feedback": coverage,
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
    args = p.parse_args(argv)
    result = run_for_folder(
        args.folder, rootfs=args.rootfs, dfilter=args.dfilter, only=args.only,
        max_length=args.max_length, max_rounds=args.max_rounds,
        run_dynamic=args.run_dynamic)
    print(json.dumps({"status": result["status"],
                      "positive_chains": result["positive_chains"],
                      "folder": result["folder"]}, ensure_ascii=False))
    return 0 if result["status"] == "positive" else 2


if __name__ == "__main__":
    raise SystemExit(main())

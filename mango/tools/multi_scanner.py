"""Multi-class static scanner orchestrator for an ELF firmware.

The old single funnel (source->sink candidates only) misses logic auth bugs
and hard-coded credentials.  This module runs independent scanner classes and
keeps their evidence separate:

* source-sink: existing overflow/cmdi batch candidate collection
* auth-logic: reviewed HMAC-prefix comparison rule over every decompiled function
* credentials: high-signal hard-coded credential/config string candidates
* lua-script: optional rootfs Lua sink candidates (for Lua/JNAP stacks)
* luaq-rpc: optional LuaQ/OUI RPC plugin candidate inventory

It also reports the available M60 runtime-keep dynamic scenarios for the
profile.  Static hits remain review candidates; they are not vulnerability
verdicts.

CLI:
    python -m mango.tools.multi_scanner --config <cfg> --binary <httpd> \
        --rootfs <rootfs> --output <multi-scan.json>
        [--classes sink,auth,credentials,lua,luaq]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from pathlib import Path

from mango.analysis.auth_logic_rules import find_attacker_controlled_hmac_prefix_compare
from mango.tools.auth_logic_scan import scan_ida

TASK = "批量检查危险符号引用，逐项追踪输入、传播、校验与可达性，保留证据缺口"


def _sink_class(ida, config, binary: Path, output_dir: Path, progress=print) -> dict:
    from mango.tools import batch_analysis
    limits = batch_analysis.settings(config)
    roots = output_dir / "sink"
    roots.mkdir(parents=True, exist_ok=True)
    all_candidates = {}
    dirs = []
    for focus in ("overflow", "cmdi"):
        folder, batch = batch_analysis.prepare(
            binary, focus, TASK, config, ida, limits, None,
            run_root=str(roots))
        batch["analysis_method"] = "study"
        batch_analysis.persist(folder, batch)
        batch_analysis.run(folder, batch, ida, config, True)
        batch = json.loads((folder / "batch.json").read_text(encoding="utf-8"))
        dirs.append(str(folder))
        for c in batch.get("candidates") or []:
            addr = c["function"]["address"].lower()
            entry = all_candidates.setdefault(addr, {
                "address": addr, "names": [], "focus": [],
                "references": [], "function_size": c["function"].get("size", ""),
            })
            if c["function"]["name"] not in entry["names"]:
                entry["names"].append(c["function"]["name"])
            if focus not in entry["focus"]:
                entry["focus"].append(focus)
            entry["references"].extend(c.get("references") or [])
        progress(f"source-sink {focus}: {len(batch.get('candidates') or [])} candidates")
    union = sorted(all_candidates.values(), key=lambda x: int(x["address"], 16))
    union_path = roots / "candidates_union.json"
    union_path.write_text(json.dumps(
        {"schema": "mango-multi-scan-sink-union/1", "count": len(union),
         "candidates": union}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"class": "source-sink", "candidates": len(union),
            "batch_dirs": dirs, "union_path": str(union_path),
            "note": "collection only; run Study per candidate for verdicts"}


_CRED_RE = re.compile(
    rb"(?i)(?:admin\s*:\s*admin|(?:password|passwd|secret)\s*[:=]\s*[^\x00\r\n\s]{1,80})")


def scan_credentials(rootfs, *, max_files: int = 4000, max_hits: int = 200) -> list[dict]:
    """Find high-signal embedded credential strings in likely firmware files.

    This is a heuristic candidate list: hits need source/config validation.
    """
    root = Path(rootfs)
    hits = []
    scanned = 0
    for sub in ("etc", "usr/bin", "usr/sbin", "bin", "sbin"):
        base = root / sub
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if scanned >= max_files or len(hits) >= max_hits:
                return hits
            if not path.is_file() or path.is_symlink():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if len(data) > 32 * 1024 * 1024:
                continue
            scanned += 1
            for match in _CRED_RE.finditer(data):
                text = data[max(0, match.start() - 40):match.start() + 160]
                text = text.replace(b"\x00", b" ").decode("latin-1", "replace")
                hits.append({"class": "credentials", "file": str(path.relative_to(root)),
                             "offset": match.start(),
                             "match": match.group(0).decode("latin-1", "replace")[:120],
                             "context": text[:400], "confidence": "candidate-review"})
                if len(hits) >= max_hits:
                    return hits
    return hits


def scan(config: dict, binary, rootfs, output, *, classes=None, progress=print) -> dict:
    import agent
    from mango.dynamic import m60_runtime_keeps, m32_runtime_auth, dir615c2_runtime

    classes = list(classes or ["sink", "auth", "credentials"])
    out = Path(output).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    binary = Path(binary).resolve()
    actual_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    needs_ida = any(c in classes for c in ("sink", "auth"))
    ida = agent.IDA(config) if needs_ida else None
    if ida is not None:
        meta = ida.metadata()
        if meta.get("sha256", "").lower() != actual_sha:
            raise ValueError("IDA metadata sha256 does not match --binary")
    result = {"schema": "mango-multi-scan/1", "binary": str(binary),
              "binary_sha256": actual_sha, "classes": classes,
              "started_at": time.time(), "results": {}}
    if "sink" in classes and ida is not None:
        result["results"]["source-sink"] = _sink_class(
            ida, config, binary, out.parent / (out.stem + "_sink"), progress)
        # _sink_class writes raw batches under <output-stem>_sink/sink/...
    if "auth" in classes and ida is not None:
        auth = scan_ida(ida, progress=progress)
        auth_path = out.parent / (out.stem + "_auth.json")
        auth_path.write_text(json.dumps(auth, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
        result["results"]["auth-logic"] = {
            "class": "auth-logic", "hits": auth["hits"],
            "functions_scanned": auth["functions_scanned"],
            "functions_decompiled": auth.get("functions_decompiled"),
            "decompile_errors": auth.get("decompile_errors"),
            "coverage_ok": auth.get("coverage_ok"),
            "coverage_warning": auth.get("coverage_warning"),
            "path": str(auth_path)}
    if "credentials" in classes and rootfs:
        cred_hits = scan_credentials(rootfs)
        result["results"]["credentials"] = {
            "class": "credentials", "hits": cred_hits,
            "note": "heuristic; validate config/source generation"}
    if "lua" in classes and rootfs:
        from mango.analysis import lua_script_scan
        lua = lua_script_scan.scan_root(rootfs)
        lua_path = out.parent / (out.stem + "_lua.json")
        lua_path.write_text(json.dumps(lua, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
        result["results"]["lua-script"] = {
            "class": "lua-script",
            "candidate_count": lua.get("candidate_count"),
            "files_seen": lua.get("files_seen"),
            "candidates": lua.get("candidates") or [],
            "path": str(lua_path),
            "note": "Lua sink candidate finder; validate JNAP/action binding and runtime schema",
        }
    if "luaq" in classes and rootfs:
        from mango.analysis import luaq_plugin_scan
        luaq = luaq_plugin_scan.scan_root(rootfs)
        if not luaq.get("files_seen") and not luaq.get("candidates"):
            # Non-GL targets (for example TP-Link LuCI) compile ordinary
            # *.lua files to LuaQ instead of placing bytecode in
            # usr/lib/oui-httpd/rpc.  Fall back to a whole-tree scan.
            luaq = luaq_plugin_scan.scan_tree(rootfs)
        luaq_path = out.parent / (out.stem + "_luaq.json")
        luaq_path.write_text(json.dumps(luaq, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
        result["results"]["luaq-rpc"] = {
            "class": "luaq-rpc",
            "mode": luaq.get("mode", "luaq-rpc"),
            "files_seen": luaq.get("files_seen"),
            "candidate_count": luaq.get("candidate_count"),
            "high_confidence": luaq.get("high_confidence"),
            "candidates": luaq.get("candidates") or [],
            "path": str(luaq_path),
            "note": "LuaQ/OUI RPC heuristic candidate inventory; "
                    "validate method attribution, schema, auth and runtime effect",
        }
    try:
        profile = m60_runtime_keeps.detect_profile(rootfs)
        result["dynamic_scenarios"] = {
            "profile": profile["name"],
            "available": sorted(m60_runtime_keeps.SCENARIOS),
            "note": "run via python -m mango.dynamic.m60_runtime_keeps --rootfs ... --scenario ...",
        }
    except Exception:
        try:
            profile = m32_runtime_auth.detect_profile(rootfs)
            result["dynamic_scenarios"] = {
                "profile": profile["name"],
                "available": sorted(m32_runtime_auth.SCENARIOS),
                "note": "run via sudo python -m mango.dynamic.m32_runtime_auth --rootfs ... "
                        "--scenario auth-logic-sub423160",
                "requires_root": True,
                "mode_patch": "sub_422A80 -> WirelessRouter 0x40",
            }
        except Exception:
            try:
                profile = dir615c2_runtime.detect_profile(rootfs)
                result["dynamic_scenarios"] = {
                    "profile": profile["name"],
                    "available": sorted(dir615c2_runtime.SCENARIOS) + sorted(dir615c2_runtime.CVE_SCENARIOS),
                    "note": "run via sudo python -m mango.dynamic.dir615c2_runtime "
                            "--rootfs ... --scenario <wps_pin_command_injection|"
                            "ntp_server_command_injection>",
                    "requires_root": True,
                    "login": "admin/blank via login.asp frontend base64 fields",
                }
            except Exception:
                result["dynamic_scenarios"] = {
                    "available": [], "note": "no matching M60/M32/DIR615 profile"}
    result["elapsed_s"] = round(time.time() - result["started_at"], 1)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--classes", default="sink,auth,credentials",
                        help="comma list of sink, auth, credentials, lua, luaq")
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    result = scan(config, args.binary, args.rootfs, args.output,
                  classes=[x.strip() for x in args.classes.split(",") if x.strip()])
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

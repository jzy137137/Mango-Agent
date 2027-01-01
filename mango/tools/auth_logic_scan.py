"""Blind whole-binary scan for reviewed authentication-logic shapes.

This is deliberately independent of source→sink candidate collection: a logic
bug such as CVE-2026-7554's HMAC-prefix compare has no dangerous sink and was
missed by the overflow/cmdi candidate union.  The scan walks every function
returned by IDA's list_functions, decompiles it, and applies the reviewed
auth-logic rule.  A hit is a review candidate, not a vulnerability verdict.

Run:
    python -m mango.tools.auth_logic_scan --config <config.json> \
        --output runs/.../auth-logic-scan.json
"""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path

from mango.analysis.auth_logic_rules import find_attacker_controlled_hmac_prefix_compare


FUNCTION_LINE_RE = re.compile(r"^(0x[0-9a-fA-F]+)\s+(\S+)\s+(0x[0-9a-fA-F]+)$")


def read_function_inventory(path):
    """Read an IDA-style ``0xADDR name size`` function inventory."""
    functions = []
    for raw in Path(path).read_text(encoding="utf-8-sig").splitlines():
        match = FUNCTION_LINE_RE.match(raw.strip())
        if match:
            functions.append({"address": match.group(1).lower(),
                              "name": match.group(2), "size": match.group(3)})
    return functions


def list_ida_functions(ida):
    """Collect all functions from IDA MCP for a bulk decompiler pass."""
    functions = []
    offset = 0
    while True:
        page = ida.execute("functions", {"offset": offset, "count": 100})
        funcs = page.get("data") or []
        functions.extend(funcs)
        if len(funcs) < 100:
            break
        nxt = page.get("next_offset")
        if nxt is None or nxt <= offset:
            break
        offset = nxt
    return functions


def scan_ghidra(ghidra, functions, *, progress=None, max_functions: int | None = None) -> dict:
    """Scan a function inventory after one bulk Ghidra decompilation pass.

    IDA's MIPS builds may lack Hex-Rays, and invoking Ghidra once per function
    makes whole-binary scanning impractical.  ``GhidraDecompiler.decompile``
    accepts a list and runs one headless import/decompile pass, so this variant
    decompiles the whole inventory in bulk and applies the same auth rule.
    """
    functions = list(functions)
    if max_functions is not None:
        functions = functions[:max_functions]
    started = time.time()
    records = ghidra.decompile([item["address"] for item in functions]) if functions else {}
    hits = []
    scanned = 0
    errors = 0
    skipped_no_function = 0
    for item in functions:
        key = str(item["address"]).strip().lower().removeprefix("0x")
        record = records.get(key) or {}
        if record.get("status") != "ok":
            error = record.get("error") or ""
            if "no function containing" in error:
                # Import/PLT thunks have no function body in Ghidra.
                skipped_no_function += 1
            else:
                errors += 1
            continue
        scanned += 1
        hit = find_attacker_controlled_hmac_prefix_compare(record.get("code") or "")
        if hit:
            hits.append({"function": item.get("name", ""), "address": item.get("address"),
                         "size": item.get("size", ""), **hit})
            if progress:
                progress(f"auth-logic HIT {item.get('name', '')} {item.get('address')}")
        if progress and scanned % 100 == 0:
            progress(f"auth-logic scanned {scanned} functions, hits={len(hits)}")
    coverage_ok = scanned > 0
    return {
        "schema": "mango-auth-logic-scan/1",
        "backend": "ghidra-bulk",
        "started_at": started,
        "elapsed_s": round(time.time() - started, 1),
        "functions_seen": len(functions),
        "functions_scanned": scanned,
        "functions_decompiled": scanned,
        "decompile_errors": errors,
        "skipped_no_function": skipped_no_function,
        "hits": hits,
        "coverage_ok": coverage_ok,
        "coverage_warning": (
            "NO function bodies were decompiled; zero hits is NOT evidence of no "
            "auth-logic bug" if not coverage_ok else None
        ),
        "note": "review candidates only; dynamic verification is still required. "
                "A missing hit does not prove absence of an auth-logic bug. "
                "Import/PLT thunks without a Ghidra function body are counted as skipped_no_function.",
    }


def scan_ida(ida, *, progress=None, max_functions: int | None = None) -> dict:
    """Scan all functions from IDA MCP using only the code-level auth rule."""
    offset = 0
    scanned = 0
    errors = 0
    hits = []
    function_total = 0
    started = time.time()
    while True:
        page = ida.execute("functions", {"offset": offset, "count": 100})
        funcs = page.get("data") or []
        function_total += len(funcs)
        if not funcs:
            break
        for item in funcs:
            address = item.get("address")
            name = item.get("name", "")
            try:
                result = ida.execute("decompile", {"address": address})
                code = result.get("code", "") if isinstance(result, dict) else str(result)
                hit = find_attacker_controlled_hmac_prefix_compare(code or "")
            except Exception:
                errors += 1
                hit = None
            scanned += 1
            if hit:
                hits.append({"function": name, "address": address, "size": item.get("size", ""),
                             **hit})
                if progress:
                    progress(f"auth-logic HIT {name} {address}")
            if progress and scanned % 100 == 0:
                progress(f"auth-logic scanned {scanned} functions, hits={len(hits)}")
            if max_functions and scanned >= max_functions:
                break
        if max_functions and scanned >= max_functions:
            break
        nxt = page.get("next_offset")
        if nxt is None or nxt <= offset:
            break
        offset = nxt
    return {
        "schema": "mango-auth-logic-scan/1",
        "started_at": started,
        "elapsed_s": round(time.time() - started, 1),
        "functions_seen": function_total,
        "functions_scanned": scanned,
        "functions_decompiled": scanned - errors,
        "decompile_errors": errors,
        "hits": hits,
        "coverage_ok": scanned - errors > 0,
        "coverage_warning": (
            "ALL decompile calls failed; zero hits is NOT evidence of no auth-logic bug "
            "(enable an ARM Hex-Rays decompiler or use a supported binary)"
            if scanned and errors == scanned else None
        ),
        "note": "review candidates only; dynamic verification is still required. "
                "A missing hit does not prove absence of an auth-logic bug.",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--max-functions", type=int, default=None)
    parser.add_argument("--backend", choices=("ida", "ghidra-bulk"), default="ida")
    parser.add_argument("--binary", help="ELF binary (required for --backend ghidra-bulk)")
    parser.add_argument("--function-list",
                        help="UTF-8 inventory lines '0xADDR name size' for ghidra-bulk")
    parser.add_argument("--workspace", help="Ghidra workspace directory for ghidra-bulk")
    args = parser.parse_args(argv)

    import agent  # repository-root MCP adapter

    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    if args.backend == "ghidra-bulk":
        if not args.binary:
            parser.error("--binary is required for --backend ghidra-bulk")
        from mango.analysis.ghidra_backend import GhidraDecompiler
        if args.function_list:
            functions = read_function_inventory(args.function_list)
        else:
            ida = agent.IDA(config)
            functions = list_ida_functions(ida)
        decompiler = GhidraDecompiler(args.binary, config, workspace=args.workspace)
        result = scan_ghidra(decompiler, functions, progress=print,
                             max_functions=args.max_functions)
        result["binary"] = str(args.binary)
    else:
        ida = agent.IDA(config)
        result = scan_ida(ida, progress=print, max_functions=args.max_functions)
        result["ida_metadata"] = ida.metadata()
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                                 encoding="utf-8")
    print(json.dumps({"output": args.output, "functions_scanned": result["functions_scanned"],
                      "hits": result["hits"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

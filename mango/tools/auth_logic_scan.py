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
import time
from pathlib import Path

from mango.analysis.auth_logic_rules import find_attacker_controlled_hmac_prefix_compare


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
    args = parser.parse_args(argv)

    import agent  # repository-root MCP adapter

    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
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

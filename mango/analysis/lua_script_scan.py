"""Conservative source-level candidates for command sinks in Lua firmware scripts.

This is intentionally a candidate finder, not a proof engine.  It locates
``os.execute`` / ``io.popen`` calls in ``*.lua`` files and reports nearby
request-style inputs (for example ``input.delayTimer``).  The LN1400
CVE-2026-155219 path is JNAP JSON -> Lua input.delayTimer -> string.format ->
os.execute; a file may be routed through a CGI/FastCGI dispatcher rather than
through an ELF symbol, so the ELF/IDA pipeline cannot see it.

CLI: ``python -m mango.analysis.lua_script_scan <rootfs> [--json]``
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SINKS = {
    "os.execute": re.compile(r"\bos\s*\.\s*execute\s*\("),
    "io.popen": re.compile(r"\bio\s*\.\s*popen\s*\("),
}
FUNC_DEF = re.compile(r"\b(?:local\s+)?function\s+([A-Za-z_][\w.:]*)\s*\(([^)]*)\)")
INPUT_REF = re.compile(
    r"\b(?:input|request|req|params?|args?|argv|web)\s*(?:\.\s*|\[\s*['\"])([A-Za-z_]\w*)")
FORMAT_CALL = re.compile(r"(?:string\s*\.\s*)?format\s*\(")
WINDOW = 25


def scan_text(text: str, file_name: str = "<string>") -> list[dict]:
    """Return candidate dicts for one Lua source file (line numbers are 1-based)."""
    lines = text.splitlines()
    funcs: list[tuple[int, str, list[str]]] = []
    for no, line in enumerate(lines, 1):
        m = FUNC_DEF.search(line)
        if m:
            funcs.append((no, m.group(1), [a.strip() for a in m.group(2).split(",") if a.strip()]))
    out = []
    for no, line in enumerate(lines, 1):
        for sink, pattern in SINKS.items():
            if not pattern.search(line):
                continue
            start = max(0, no - WINDOW - 1)
            window = lines[start:no]
            fields = []
            seen_fields = set()
            for off, wline in enumerate(window, start + 1):
                for f in INPUT_REF.findall(wline):
                    if f in seen_fields:
                        continue
                    seen_fields.add(f)
                    fields.append({"field": f, "line": off, "text": wline.strip()[:300]})
            fmt = None
            for off, wline in enumerate(window, start + 1):
                if FORMAT_CALL.search(wline) or "format" in wline:
                    fmt = {"line": off, "text": wline.strip()[:300]}
            fn = None
            for fno, fname, fargs in funcs:
                if fno <= no and (fn is None or fno >= fn["line"]):
                    fn = {"name": fname, "line": fno, "args": fargs}
            # Only callers with a nearby request-style field are candidates;
            # constant-only os.execute calls stay out of the list.
            if not fields:
                continue
            out.append({
                "file": file_name, "line": no, "sink": sink,
                "function": fn,
                "fields": fields,
                "format": fmt,
                "sink_text": line.strip()[:400],
                "confidence": "high" if len(fields) == 1 else "review",
            })
    return out


def scan_root(root: str | Path, max_files: int = 20000) -> dict:
    root = Path(root)
    candidates = []
    files_seen = 0
    for p in sorted(root.rglob("*.lua")):
        if files_seen >= max_files:
            break
        files_seen += 1
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for item in scan_text(text, str(p.relative_to(root))):
            item["absolute_path"] = str(p)
            candidates.append(item)
    return {"schema": "mango-lua-script-scan/1", "root": str(root),
            "files_seen": files_seen, "candidate_count": len(candidates),
            "candidates": candidates}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    want_json = "--json" in argv
    argv = [a for a in argv if a != "--json"]
    if len(argv) != 1:
        print("usage: python -m mango.analysis.lua_script_scan <rootfs> [--json]", file=sys.stderr)
        return 2
    result = scan_root(argv[0])
    if want_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"files_seen={result['files_seen']} candidates={result['candidate_count']}")
        for c in result["candidates"]:
            fields = ",".join(f["field"] for f in c["fields"])
            fn = (c.get("function") or {}).get("name", "?")
            print(f"{c['file']}:{c['line']} {fn} {c['sink']} fields={fields} confidence={c['confidence']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

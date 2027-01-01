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
FORMVALUE_INPUT = re.compile(
    r"(?:http|luci\s*\.\s*http)\s*\.\s*formvalue\s*\(\s*['\"]([^'\"]+)['\"]")
FORMVALUE_ANY = re.compile(
    r"(?:http|luci\s*\.\s*http)\s*\.\s*formvalue\s*\(")
NGX_REQ_INPUT = re.compile(
    r"ngx\s*\.\s*req\s*\.\s*get_(uri|post)_args\s*\(\s*\)\s*"
    r"(?:\.\s*([A-Za-z_]\w*)|\[\s*['\"]([^'\"]+)['\"]\s*\])?")
NGX_VAR_INPUT = re.compile(r"ngx\s*\.\s*var\s*\.\s*([A-Za-z_]\w*)")
LUCI_ENTRY = re.compile(
    r"entry\s*\(\s*\{([^}]*)\}\s*,\s*call\s*\(\s*['\"]([^'\"]+)['\"]\s*\)")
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
                names = list(INPUT_REF.findall(wline))
                names.extend(FORMVALUE_INPUT.findall(wline))
                if FORMVALUE_ANY.search(wline) and not FORMVALUE_INPUT.search(wline):
                    names.append("formvalue")
                for match in NGX_REQ_INPUT.finditer(wline):
                    names.append(match.group(2) or match.group(3)
                                 or f"{match.group(1)}_args")
                names.extend(NGX_VAR_INPUT.findall(wline))
                for f in names:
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
    routes: dict[str, dict[str, str]] = {}
    for p in sorted(root.rglob("*.lua")):
        if files_seen >= max_files:
            break
        files_seen += 1
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        relative = str(p.relative_to(root))
        for match in LUCI_ENTRY.finditer(text):
            segments = re.findall(r"['\"]([^'\"]+)['\"]", match.group(1))
            if not segments:
                continue
            routes.setdefault(relative, {})[match.group(2)] = (
                "/cgi-bin/luci/" + "/".join(segments))
        for item in scan_text(text, relative):
            item["absolute_path"] = str(p)
            function = (item.get("function") or {}).get("name")
            route = (routes.get(relative) or {}).get(function or "")
            if route:
                item["route"] = route
            candidates.append(item)
    return {"schema": "mango-lua-script-scan/1", "root": str(root),
            "files_seen": files_seen, "candidate_count": len(candidates),
            "candidates": candidates, "routes": routes}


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

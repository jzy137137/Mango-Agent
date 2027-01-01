"""Conservative candidate extraction for GL-style LuaQ/OUI RPC plugins.

GL.iNet admin panels load RPC handlers from ``usr/lib/oui-httpd/rpc/<object>``.
Many handlers are Lua 5.4 bytecode with a vendor header (``\\x1bLuaQ``), so the
source scanner in :mod:`mango.analysis.lua_script_scan` cannot see them and the
ELF/IDA pipeline cannot see them either.  This module provides a *candidate
finder* for that layer, not a Lua bytecode verifier:

* it recognises the LuaQ header and records the embedded source path;
* it extracts the likely exported RPC method names from the constant region
  before the first function body;
* it groups command sink tokens (``os.execute`` / ``io.popen`` /
  ``ngx.pipe.spawn`` / ``system``) into clusters and collects nearby
  argument-shaped strings as parameter candidates;
* it ranks method guesses by token overlap with those parameters.

The result is deliberately labelled as a heuristic inventory.  Dynamic tests
still have to prove reachability, authentication, validation and effect.

CLI::

    python -m mango.analysis.luaq_plugin_scan <rootfs> [--json]
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SCHEMA = "mango-luaq-rpc-scan/1"
MAGIC = b"\x1bLuaQ"
DEFAULT_RPC_DIR = "usr/lib/oui-httpd/rpc"
_PRINTABLE = re.compile(rb"[ -~]{2,}")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,40}")
_FIELD = re.compile(r"[a-z][a-z0-9_]{1,24}")
_METHOD = re.compile(
    r"^(?:get|set|update|load|check|init|install|remove|delete|add|create|"
    r"save|apply|reset|restart|start|stop|reboot|poweroff|upgrade|login|"
    r"logout|read|write|list|query|scan|connect|disconnect|enable|disable|"
    r"import|export|upload|download|test|clear|commit|sync|restore|backup|"
    r"switch|toggle|change|config|info|status|count|refresh|generate|send|"
    r"exec|run|fetch|open|close|show|view|edit|copy|move|rename|mount|"
    r"unmount|format|factory|firmware|do|call|auth|verify|validate|report)"
    r"(?:_|$)",
    re.IGNORECASE,
)

# Tokens which start the body of the module rather than its exported method
# table.  ``open`` is included for sqlite-heavy handlers; ``access`` is not,
# because several modules require an ``access`` helper before the method table.
_BODY_BOUNDARY = {
    "pcall", "call", "io", "os", "string", "table", "math", "base", "cursor",
    "new", "validator", "tonumber", "tostring", "pairs", "ipairs", "params",
    "open",
}

# Lua/runtime/module words that should not be mistaken for HTTP/RPC parameters.
_STOPWORDS = {
    "require", "cjson", "uci", "lfactory", "hardware", "luatz", "access", "io",
    "os", "string", "table", "math", "ngx", "fs", "utils", "ubus", "lsqlite3",
    "oui", "rpc", "base", "cursor", "type", "tonumber", "tostring", "pairs",
    "ipairs", "params", "pcall", "xpcall", "assert", "error", "print", "next",
    "select", "rawget", "rawset", "setmetatable", "getmetatable", "unpack",
    "pack", "format", "match", "gsub", "find", "sub", "rep", "len", "concat",
    "insert", "remove", "sort", "upper", "lower", "byte", "char", "reverse",
    "gmatch", "close", "read", "write", "open", "popen", "execute", "spawn",
    "system", "new", "call", "validator", "zoneinfo", "ERROR_CODE_INVALID_PARAMS",
    "err_code", "err_msg", "result", "res", "ok", "data", "url", "path", "file",
    "lang", "value", "label", "id", "name", "count", "get", "set",
    "commit", "sync", "restart", "err", "info", "main", "function", "local",
    "return", "if", "then", "else", "elseif", "end", "for", "while", "do",
    "repeat", "until", "in", "and", "or", "not", "true", "false", "nil", "pipe",
    "readfile", "writefile", "decode", "encode", "foreach", "lines", "line",
    "boolean", "number", "cancel", "timeout", "wait", "reload", "sleep",
    "restart", "delete", "rm", "touch",
}

_SINK_NAMES = {
    "execute": "os.execute",
    "popen": "io.popen",
    "spawn": "ngx.pipe.spawn",
    "system": "system",
}
_COMMAND_SINKS = {"os.execute", "io.popen", "ngx.pipe.spawn", "system"}
_MUTATING_VERB = re.compile(
    r"^(?:update|set|save|add|install|apply|upload|write|send|start|restart|"
    r"change|enable|disable|delete|remove|reset|restore|import|export|create|"
    r"run|do)_",
    re.IGNORECASE,
)
_COMMAND_LITERAL = re.compile(
    r"^(?:\.\s+/|include\s+|/etc/|/sbin/|/usr/|sed\b|ping\b|"
    r"traceroute\b|kill\b|sleep\b|echo\b|rm\b|cp\b|mv\b|cat\b|"
    r"nvrammanager\b|sysupgrade\b|uci\b|curl\b|wget\b|touch\b|mkdir\b|"
    r"chmod\b|ln\b|sh\b|iptables\b|ebtables\b|insmod\b|rmmod\b|modprobe\b|"
    r"ubus\b|jsonfilter\b|fw_printenv\b|reboot\b|poweroff\b|"
    r"start-stop-daemon\b|killall\b)",
    re.IGNORECASE,
)


def _strings(data: bytes) -> list[tuple[int, str]]:
    return [(m.start(), m.group().decode("ascii", "ignore"))
            for m in _PRINTABLE.finditer(data)]


def _identifiers(items: list[tuple[int, str]]) -> list[tuple[int, str]]:
    return [(offset, text) for offset, text in items
            if _IDENT.fullmatch(text)]


def _extract_methods(identifiers: list[tuple[int, str]]) -> list[str]:
    """Return likely exported RPC methods from the module's table constants."""
    started = False
    methods: list[str] = []
    for offset, text in identifiers:
        if not started:
            if text == "require" and offset < 2000:
                started = True
            continue
        if text in _BODY_BOUNDARY and methods:
            break
        if _METHOD.match(text) and text not in _STOPWORDS and text not in methods:
            methods.append(text)
    return methods


def _field_offsets(identifiers: list[tuple[int, str]],
                   methods: list[str]) -> list[tuple[int, str]]:
    method_set = set(methods)
    out = []
    for offset, text in identifiers:
        if text in method_set or text in _STOPWORDS:
            continue
        if _FIELD.fullmatch(text):
            out.append((offset, text))
    return out


def _clusters(anchors: list[tuple[int, str]], max_gap: int = 1500):
    groups: list[list[tuple[int, str]]] = []
    for offset, text in anchors:
        if groups and offset - groups[-1][-1][0] <= max_gap:
            groups[-1].append((offset, text))
        else:
            groups.append([(offset, text)])
    return groups


def _infer_luci_routes(identifiers: list[tuple[int, str]]) -> list[dict]:
    """Best-effort extraction of LuCI ``entry(...) / call(...)`` registrations."""
    routes = []
    for index, (_offset, text) in enumerate(identifiers):
        if text != "entry":
            continue
        segments = []
        handler = None
        saw_call = False
        for _next_offset, token in identifiers[index + 1:index + 20]:
            if token == "leaf":
                break
            if token == "call":
                saw_call = True
                continue
            if saw_call:
                if handler is None and re.fullmatch(
                        r"[A-Za-z_][A-Za-z0-9_]*", token):
                    handler = token
                continue
            if re.fullmatch(r"[A-Za-z0-9_.-]+", token) and token not in {
                    "entry", "call", "leaf"}:
                if handler is None:
                    segments.append(token)
        if segments and handler:
            route = "/cgi-bin/luci/" + "/".join(segments)
            if route not in [item["endpoint"] for item in routes]:
                routes.append({"endpoint": route, "segments": segments,
                               "handler": handler})
    return routes


def _command_literals(items: list[tuple[int, str]], lo: int, hi: int) -> list[str]:
    out = []
    for offset, text in items:
        if lo <= offset <= hi and len(text) <= 300 and _COMMAND_LITERAL.match(text):
            if text not in out:
                out.append(text)
    return out


def _rank_methods(methods: list[str], fields: list[str]) -> list[tuple[float, str]]:
    field_tokens = set()
    for field in fields:
        field_tokens.update(token for token in field.lower().split("_") if token)
    ranked = []
    for method in methods:
        tokens = {token for token in method.lower().split("_") if token}
        score = float(len(tokens & field_tokens))
        if score and _MUTATING_VERB.match(method):
            score += 0.75
        if score:
            ranked.append((score, method))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    return ranked


def _candidate_confidence(sinks: list[str], method: str | None,
                          score: float, fields: list[str]) -> str:
    command = any(sink in _COMMAND_SINKS for sink in sinks)
    if command and method and score >= 1.5 and len(fields) >= 3:
        return "high"
    if command and (method or len(fields) >= 2):
        return "review"
    return "low"


def scan_bytes(data: bytes, *, object_name: str, file_name: str = "",
               generic: bool = False) -> dict:
    """Extract methods, sink clusters and ranked method guesses from one file."""
    if not data.startswith(MAGIC):
        return {"object": object_name, "file": file_name, "kind": "not-luaq",
                "methods": [], "candidates": []}
    source = ""
    if len(data) >= 16:
        size = int.from_bytes(data[12:16], "little")
        if 0 < size <= len(data) - 16:
            source = data[16:16 + size].split(b"\0", 1)[0].decode(
                "utf-8", "replace").lstrip("@=")
    items = _strings(data)
    identifiers = _identifiers(items)
    methods = _extract_methods(identifiers)
    routes = _infer_luci_routes(identifiers)
    field_items = _field_offsets(identifiers, methods)
    anchors = [(offset, text) for offset, text in identifiers
               if text in _SINK_NAMES]
    candidates = []
    seen = set()
    for cluster in _clusters(anchors):
        lo = cluster[0][0] - 900
        hi = cluster[-1][0] + 900
        fields = []
        for offset, text in field_items:
            if lo <= offset <= hi and text not in fields:
                fields.append(text)
        sinks = []
        for _offset, token in cluster:
            name = _SINK_NAMES[token]
            if name not in sinks:
                sinks.append(name)
        ranked = _rank_methods(methods, fields)
        method = ranked[0][1] if ranked else None
        score = ranked[0][0] if ranked else 0.0
        confidence = _candidate_confidence(sinks, method, score, fields)
        command_literals = _command_literals(items, lo, hi)
        if command_literals and confidence == "review":
            confidence = "high" if fields else "review"
        key = (method, tuple(sinks), tuple(fields))
        if key in seen:
            continue
        seen.add(key)
        item = {
            "object": object_name,
            "file": file_name or object_name,
            "kind": "luaq-file" if generic else "luaq-rpc",
            "source_path": source,
            "sinks": sinks,
            "sink_tokens": [{"offset": offset, "text": token}
                            for offset, token in cluster],
            "fields": fields,
            "command_literals": command_literals,
            "methods": methods,
            "method": method,
            "method_score": score,
            "method_confidence": "heuristic" if method else "none",
            "confidence": confidence,
            "routes": routes,
            "transport": ({
                "protocol": "http-luci",
                "endpoint": routes[0]["endpoint"] if routes else "",
                "handler": routes[0]["handler"] if routes else "",
            } if generic else {
                "protocol": "gl-rpc",
                "endpoint": "/rpc",
                "object": object_name,
                "method": method,
            }),
            "evidence_range": [cluster[0][0], cluster[-1][0]],
        }
        candidates.append(item)
    return {
        "object": object_name,
        "file": file_name or object_name,
        "kind": "luaq-file" if generic else "luaq-rpc",
        "source_path": source,
        "bytes": len(data),
        "methods": methods,
        "routes": routes,
        "candidate_count": len(candidates),
        "candidates": candidates,
    }


def scan_root(root: str | Path, *,
              rpc_dir: str = DEFAULT_RPC_DIR,
              max_files: int = 200) -> dict:
    root = Path(root)
    base = root / rpc_dir
    files = []
    candidates = []
    if base.is_dir():
        for path in sorted(base.iterdir(), key=lambda item: item.name):
            if len(files) >= max_files:
                break
            if not path.is_file():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if not data.startswith(MAGIC):
                continue
            relative = str(path.relative_to(root)).replace("\\", "/")
            scanned = scan_bytes(data, object_name=path.name,
                                 file_name=relative)
            files.append(scanned)
            for index, candidate in enumerate(scanned.get("candidates") or [], 1):
                item = dict(candidate)
                item["id"] = f"R{len(candidates) + 1:03d}"
                item["object"] = path.name
                item["candidate_index"] = index
                candidates.append(item)
    # Rank command-sink candidates with a method guess before weaker clusters.
    order = {"high": 0, "review": 1, "low": 2}
    candidates.sort(key=lambda item: (
        order.get(item.get("confidence"), 9),
        -float(item.get("method_score") or 0),
        str(item.get("object") or ""),
        int((item.get("evidence_range") or [0])[0] or 0),
    ))
    for index, item in enumerate(candidates, 1):
        item["id"] = f"R{index:03d}"
    return {
        "schema": SCHEMA,
        "root": str(root),
        "rpc_dir": rpc_dir,
        "files_seen": len(files),
        "objects": [item["object"] for item in files],
        "candidate_count": len(candidates),
        "high_confidence": sum(1 for item in candidates
                               if item.get("confidence") == "high"),
        "files": [{k: v for k, v in item.items() if k != "candidates"}
                  for item in files],
        "candidates": candidates,
        "note": ("LuaQ/OUI RPC candidate inventory: sink clusters and nearby "
                 "argument-shaped constants. Method attribution is heuristic; "
                 "reachability, schema and authentication require dynamic "
                 "validation."),
    }


def scan_tree(root: str | Path, *, suffixes=(".lua",),
              max_files: int = 2000) -> dict:
    """Scan every LuaQ-compiled file in a rootfs (not only OUI RPC plugins)."""
    root = Path(root)
    suffix_set = {str(item).lower() for item in suffixes}
    files = []
    candidates = []
    for path in sorted(root.rglob("*")):
        if len(files) >= max_files:
            break
        if not path.is_file():
            continue
        if suffix_set and path.suffix.lower() not in suffix_set:
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if not data.startswith(MAGIC):
            continue
        relative = str(path.relative_to(root)).replace("\\", "/")
        scanned = scan_bytes(data, object_name=relative, file_name=relative,
                             generic=True)
        files.append(scanned)
        for index, candidate in enumerate(scanned.get("candidates") or [], 1):
            item = dict(candidate)
            item["candidate_index"] = index
            item["object"] = relative
            candidates.append(item)
    order = {"high": 0, "review": 1, "low": 2}
    candidates.sort(key=lambda item: (
        order.get(item.get("confidence"), 9),
        -len(item.get("command_literals") or []),
        -float(item.get("method_score") or 0),
        str(item.get("object") or ""),
        int((item.get("evidence_range") or [0])[0] or 0),
    ))
    for index, item in enumerate(candidates, 1):
        item["id"] = f"L{index:03d}"
    return {
        "schema": SCHEMA,
        "root": str(root),
        "mode": "luaq-tree",
        "files_seen": len(files),
        "candidate_count": len(candidates),
        "high_confidence": sum(1 for item in candidates
                               if item.get("confidence") == "high"),
        "files": [{k: v for k, v in item.items() if k != "candidates"}
                  for item in files],
        "candidates": candidates,
        "note": ("LuaQ tree candidate inventory: sink clusters, command "
                 "literals, nearby argument-shaped constants and best-effort "
                 "LuCI route inference. Static heuristics only; dynamic "
                 "reachability/auth/schema validation is required."),
    }


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    want_json = "--json" in argv
    want_all = "--all" in argv
    argv = [item for item in argv if item not in ("--json", "--all")]
    if len(argv) != 1:
        print("usage: python -m mango.analysis.luaq_plugin_scan <rootfs> [--json] [--all]",
              file=sys.stderr)
        return 2
    result = scan_tree(argv[0]) if want_all else scan_root(argv[0])
    if want_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"files={result['files_seen']} candidates={result['candidate_count']} "
              f"high={result['high_confidence']}")
        for item in result["candidates"]:
            print(f"{item['id']} {item['object']} {item.get('method') or '?'} "
                  f"sinks={','.join(item.get('sinks') or [])} "
                  f"fields={','.join((item.get('fields') or [])[:6])} "
                  f"confidence={item.get('confidence')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

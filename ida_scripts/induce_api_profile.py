"""Build a bounded fwmap-style source/sink hint profile from the open IDB.

Run from IDA's File -> Script file with the target ELF already loaded and
Hex-Rays available. The output is a JSON hint profile consumed by Mango Agent.
No function is renamed or modified in the IDB.
"""
import json
import re

import ida_hexrays
import ida_kernwin
import ida_funcs
import idautils
import idc


MIN_CALLS = 3
MIN_DISTINCT_STRINGS = 2
MAX_EVIDENCE_CALLS = 12
MAX_FUNCTIONS = 12000
SINK_NAMES = {
    "system", "_system", "popen", "execv", "execve", "execvp", "execl",
    "execlp", "doSystem", "doSystemCmd", "CsteSystem", "twsystem",
    "rut_doSystemAction", "FCGI_popen",
}
KEY_LIKE = re.compile(r"^[A-Za-z0-9_./-]{2,40}$")
CALL_NAME = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _mask_strings_and_comments(text):
    """Blank literals/comments while preserving offsets for call argument parsing."""
    out = list(text)
    i, n = 0, len(text)
    quote = None
    while i < n:
        if quote:
            if text[i] == "\\":
                if i + 1 < n:
                    out[i] = out[i + 1] = " "
                    i += 2
                    continue
            elif text[i] == quote:
                out[i] = " "
                quote = None
                i += 1
                continue
            if text[i] != "\n":
                out[i] = " "
            i += 1
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            for j in range(i, end):
                out[j] = " "
            i = end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for j in range(i, end):
                if text[j] != "\n":
                    out[j] = " "
            i = end
            continue
        if text[i] in ('"', "'"):
            quote = text[i]
            out[i] = " "
        i += 1
    return "".join(out)


def _split_args(text):
    out, start, depth, quote, escaped = [], 0, 0, None, False
    for i, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            out.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out


def _calls(code):
    mask = _mask_strings_and_comments(code)
    for match in CALL_NAME.finditer(mask):
        name = match.group(1)
        start, depth = match.end(), 1
        end = start
        while end < len(mask) and depth:
            depth += (mask[end] == "(") - (mask[end] == ")")
            end += 1
        if depth == 0:
            yield name, _split_args(code[start:end - 1])


def _string_values(args):
    found = []
    for arg in args:
        for raw in re.findall(r'"((?:\\.|[^"\\])*)"', arg):
            value = bytes(raw, "utf-8").decode("unicode_escape", errors="replace")
            if KEY_LIKE.fullmatch(value):
                found.append(value)
    return found


def _function_name(ea):
    return idc.get_func_name(ea) or ""


def main():
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler is unavailable in this IDA installation")
    output = ida_kernwin.ask_file(True, "*.json", "Save Mango private API hint profile")
    if not output:
        print("[mango-profile] cancelled")
        return

    functions = {}
    call_rows = []
    failures = 0
    ida_kernwin.show_wait_box("HIDECANCEL\nScanning IDA functions for private API patterns...")
    try:
        for index, ea in enumerate(idautils.Functions()):
            if index >= MAX_FUNCTIONS or ida_kernwin.user_cancelled():
                break
            fn = ida_funcs.get_func(ea)
            if not fn or (fn.flags & ida_funcs.FUNC_THUNK):
                continue
            name = _function_name(ea)
            try:
                code = str(ida_hexrays.decompile(ea))
            except Exception:
                failures += 1
                continue
            functions[name] = {"address": hex(ea), "code": code}
            for callee, args in _calls(code):
                callee_ea = idc.get_name_ea_simple(callee)
                if callee_ea == idc.BADADDR:
                    continue
                values = _string_values(args)
                call_rows.append({"caller": name, "caller_address": hex(ea),
                                  "callee": callee, "callee_address": hex(callee_ea),
                                  "strings": values})
            if index and index % 250 == 0:
                ida_kernwin.replace_wait_box(
                    "HIDECANCEL\nScanned %d functions; %d decompilation failures" % (index, failures))
    finally:
        ida_kernwin.hide_wait_box()

    by_callee = {}
    for row in call_rows:
        by_callee.setdefault(row["callee_address"], []).append(row)

    induced_sources = []
    source_names = []
    sink_callers = {}
    for address, rows in by_callee.items():
        name = rows[0]["callee"]
        if name in SINK_NAMES or any(name.endswith("_" + sink) for sink in SINK_NAMES):
            for row in rows:
                sink_callers.setdefault(row["caller_address"], {
                    "function": row["caller"], "function_address": row["caller_address"],
                    "via": name, "distance": 1})
        strings = sorted({value for row in rows for value in row["strings"]})
        sites = [row for row in rows if row["strings"]]
        if len(sites) < MIN_CALLS or len(strings) < MIN_DISTINCT_STRINGS:
            continue
        fn = functions.get(name, {})
        signature = fn.get("code", "").split("{", 1)[0]
        if re.search(r"\bvoid\b", signature):
            continue
        source_names.append(name)
        induced_sources.append({"function": name, "function_address": address,
            "call_sites": len(sites), "distinct_string_arguments": strings,
            "evidence": [{"caller": row["caller"], "caller_address": row["caller_address"],
                          "string_arguments": row["strings"]} for row in sites[:MAX_EVIDENCE_CALLS]],
            "confidence": "weak",
            "reason": "Repeated calls with distinct string keys resemble a private getter; input controllability is unverified"})

    profile = {
        "schema": "fwmap-inspired-api-profile/1",
        "return_sources": source_names,
        "weak_sources": source_names,
        "configuration_sources": [],
        "out_sources": {}, "sinks": {}, "copies": {}, "returns_argument": {},
        "inferred_sources": induced_sources,
        "sink_wrapper_hints": list(sink_callers.values()),
        "scan": {"functions_seen": len(functions), "call_sites_seen": len(call_rows),
                 "decompile_failures": failures, "cancelled_or_capped": len(functions) >= MAX_FUNCTIONS,
                 "thresholds": {"min_calls": MIN_CALLS,
                                "min_distinct_strings": MIN_DISTINCT_STRINGS}},
        "limitations": ["Call-site string patterns are hints, not proof of HTTP input",
                        "Sink wrapper callers are reported as hints; Mango must trace arguments into the real sink",
                        "Indirect calls and unresolved names may be missed"],
    }
    with open(output, "w", encoding="utf-8") as stream:
        json.dump(profile, stream, ensure_ascii=False, indent=2)
    print("[mango-profile] wrote %s: %d private source candidates, %d sink-wrapper callers" %
          (output, len(induced_sources), len(sink_callers)))


if __name__ == "__main__":
    main()

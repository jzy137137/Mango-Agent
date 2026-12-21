"""Recover multipart upload-filename flows that plain statement taint misses.

The D-Link M32 1.11B02 ``flupl`` handler is the motivating case.  Its
``Content-Disposition`` parser copies a filename through several buffers and
then passes a path buffer to a vendor shell wrapper (``_exec_cmd``).  The
general statement taint engine loses that value for two reasons:

* the source is a parsed header field, not a call such as websGetVar();
* the sink argument is an alias of the buffer (``a1 + 0x5D9``) written by
  ``snprintf``, not the variable name itself.

This module is a deliberately conservative, evidence-citing fallback.  It only
emits a chain when the pseudocode contains all of:

* a ``filename`` comparison in the request-header parser;
* a later shell-wrapper call whose format string receives a value derived from
  that filename (or the same buffer offset that the filename path was written
  to);
* a recorded guard/mask (or no guard) so a reviewer can see what filters exist.

The chain uses the normal firmware-study schema so the existing rules,
reports, CVE verifier and (when a suitable dynamic generator exists) queue can
consume it.  It is not a proof by itself; it tells the reviewer where to look.
"""
from __future__ import annotations

import re

from mango.analysis import statement_taint

_FILENAME_COMPARE = re.compile(
    r"\b(?:strncmp|strcmp|strstr|strchr|strpbrk)\s*\(\s*([A-Za-z_]\w*)\s*,\s*"
    r"\"((?:\\.|[^\"\\])*filename(?:\\.|[^\"\\])*)\""
)
_HEX = re.compile(r"0x[0-9a-fA-F]+")
_WRITE_CALLS = {
    "snprintf", "sprintf", "strcpy", "strncpy", "strcat", "strncat",
    "memcpy", "memmove", "strlcpy", "strlcat",
}
_SHELL_CALLS = {
    "system", "_system", "popen", "FCGI_popen", "doSystemCmd", "doSystem",
    "CsteSystem", "twsystem", "execv", "execve", "execvp", "execveat",
}
_VENDOR_WRAPPERS = {"_exec_cmd"}
_FILTER_CALLS = {"strpbrk", "strcspn", "strspn", "strstr", "strchr", "strrchr"}
_MAX_PROPAGATION = 24


def _mentions(text, names):
    return any(re.search(rf"\b{re.escape(name)}\b", str(text or ""))
               for name in names if name)


def _literal_strings(text):
    """Return decoded-ish string literals from one call argument."""
    return [m.group(1).replace('\\"', '"').replace("\\\\", "\\")
            for m in re.finditer(r'"((?:\\.|[^"\\])*)"', str(text or ""))]


def _first_ident(text):
    match = re.search(r"[A-Za-z_]\w*", str(text or ""))
    return match.group(0) if match else ""


def _filter_evidence(lines, start, names):
    """Capture comparisons/masks applied between the filename and its sink."""
    found = []
    for index in range(start, min(start + 24, len(lines))):
        text = (lines[index].get("text") or "").strip()
        for call, args, _ in statement_taint._calls(text):
            if call not in _FILTER_CALLS or not args:
                continue
            if not _mentions(" ".join(args), names):
                continue
            literal = next((s for arg in args[1:] for s in _literal_strings(arg)), "")
            if literal:
                found.append({"call": call, "literal": literal, "index": index})
    return found


def _incomplete_filter(evidence):
    """Whether the observed blacklist leaves shell metacharacters unblocked."""
    if not evidence:
        return {"filter_present": False, "missing_chars": ["`", "$"]}
    masks = [item["literal"] for item in evidence if item["call"] == "strpbrk"]
    if not masks:
        return {"filter_present": True, "missing_chars": ["`", "$"]}
    missing = sorted({char for mask in masks for char in ("`", "$") if char not in mask})
    return {"filter_present": True, "missing_chars": missing}


def analyze(ida, address, evidence_id="E0001"):
    """Return evidence-carrying upload-filename -> shell chains for a function."""
    info = ida.execute("decompiler_info", {"address": address})
    lines = (info or {}).get("lines") or []
    texts = [str(line.get("text") or "") for line in lines]
    source_index, filename_var = None, ""
    for index, text in enumerate(texts):
        match = _FILENAME_COMPARE.search(text)
        if match:
            source_index, filename_var = index, match.group(1)
            break
    if source_index is None or not filename_var:
        return []

    # Filename buffer -> parser temporaries -> path buffer.  This is a light
    # alias closure, not general-purpose taint: a name is added only when it is
    # assigned from an already-derived name or receives a derived value in a
    # known string-building call.
    derived = {filename_var}
    derived_order = [filename_var]
    offsets = set()
    alias_offsets = {}
    for index in range(source_index, len(texts)):
        body = texts[index].strip()
        if not body:
            continue
        for left, right in statement_taint._assignments_in(body):
            alias_offsets.setdefault(left, set()).update(_HEX.findall(right))
            if _mentions(right, derived) and left not in derived:
                derived.add(left)
                derived_order.append(left)
        for call, args, _ in statement_taint._calls(body):
            if call not in _WRITE_CALLS or len(args) < 2:
                continue
            # strncpy((char *)(a1 + 0x3F1), ...) puts the filename into a
            # struct field; retain the field offset so later `a1 + 0x3F1`
            # reads can be recognized.
            offsets.update(_HEX.findall(args[0]))
            values = " ".join(args[1:])
            if not (_mentions(values, derived) or
                    any(offset in values for offset in offsets)):
                continue
            destination = _first_ident(args[0])
            if destination in {"char", "const", "void", "unsigned"}:
                destination = ""
            if destination and destination not in derived:
                derived.add(destination)
                derived_order.append(destination)
    # `s = (char *)(v12 + 0x5D9)` happens before `snprintf(s, ..., v164)`
    # taints s.  Pull in offsets from every alias ever assigned to a now
    # filename-derived variable, including aliases created before the write.
    for name in derived:
        offsets.update(alias_offsets.get(name, ()))
    evidence = _filter_evidence(lines, source_index, {filename_var})
    bypass = _incomplete_filter(evidence)
    guard_lines = [texts[index].strip() for index in range(source_index, min(source_index + 24, len(texts)))
                   if texts[index].strip()]
    guard = "\x00".join(guard_lines)[:4000]

    def carries(expression):
        return _mentions(expression, derived) or any(
            offset in expression for offset in offsets)

    chains = []
    seen = set()
    for index in range(source_index + 1, len(texts)):
        body = texts[index].strip()
        if not body:
            continue
        for call, args, _ in statement_taint._calls(body):
            shell_api, via, argument_index, wrapper = "", "", None, ""
            if call in _SHELL_CALLS and args:
                # Direct libc-style shell sinks: the first argument is the
                # command (or argv[0] for exec*).  Require derived data.
                for position in range(len(args)):
                    if carries(args[position]):
                        shell_api, via, argument_index = call, args[position], position
                        break
            elif call in _VENDOR_WRAPPERS and len(args) >= 5:
                # D-Link _exec_cmd(fd, file, func, line, fmt, ...args).  The
                # tainted value is normally the printf argument after fmt.
                fmt = args[4]
                if "%s" not in fmt:
                    continue
                for position in range(5, len(args)):
                    if carries(args[position]):
                        shell_api, via, argument_index = "system", args[position], position
                        wrapper = call
                        break
            if not shell_api:
                continue
            key = (index, shell_api, argument_index, via)
            if key in seen:
                continue
            seen.add(key)
            chains.append({
                "source": {
                    "api": "multipart_filename", "kind": "external_input_candidate",
                    "index": source_index, "code": texts[source_index].strip(),
                    "source_param": "filename", "weak": False,
                    "function_address": address, "evidence_id": evidence_id,
                    "location": {"function_address": address, "evidence_id": evidence_id,
                                 "index": source_index},
                },
                "sink": {
                    "api": shell_api, "arguments": list(args),
                    "argument_index": argument_index, "via": via,
                    "index": index, "sink_category": "ci",
                    "code": body,
                    "wrapper": wrapper, "induced_sink": bool(wrapper),
                    "helper": wrapper or None, "deep_verified": False,
                    "function_address": address, "evidence_id": evidence_id,
                    "location": {"function_address": address, "evidence_id": evidence_id,
                                 "index": index},
                },
                "induced_source": False,
                "numeric_narrowed": False,
                "taint_killed": False,
                "bounded_source": None,
                "sink_verified": None,
                "propagation": [{"via": name} for name in derived_order[:_MAX_PROPAGATION]],
                "guard": guard,
                "guard_filter": evidence,
                "guard_bypass": bypass,
                "memory_write": {},
                "chain_engine": "upload_filename",
                "outer_parameter_index": None,
                "validated": None if bypass.get("missing_chars") else "strpbrk",
            })
    return chains

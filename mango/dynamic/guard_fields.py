"""Small static-guard hint extractor for form field completion.

The dynamic runner normally sends only the source parameter.  On AC15
``formSetCfm`` a source value never reaches the guarded sprintf because the
guard first requires ``funcname == "save_list_data"`` and a value longer than
four for ``funcpara2``.  The relevant literal can be in an *earlier* flow chain
than the queued sink chain, so hints are aggregated over the whole report.
Direct ``websGetVar`` truthy/numeric selectors and breakpoint conditions are
also recognized (for example Edimax ``done``, ``wanMode`` and
``updateLogInPw_page``), and unresolved ``atoi`` comparisons fall back to the
chain's source parameter when the guard slice starts after the getter.

These best-effort candidates are only hints; they still need dynamic execution.
"""
from __future__ import annotations

import itertools
import json
import re
from pathlib import Path

_GETTER = re.compile(
    r'(\w+)\s*=\s*(?:[A-Za-z_]\w*\s*\()?'
    r'sub_2BA8C\s*\(\s*[^,]+,\s*(?:\(\s*(?:int|char\s*\*)\s*\)\s*)?'
    r'"([^"]+)"')
_WEBGETVAR_IF = re.compile(
    r'if\s*\(\s*\*?\s*(?:\(\s*_BYTE\s*\*\s*\)\s*)?'
    r'websGetVar\s*\(\s*[^,]+,\s*(?:\(\s*(?:int|char\s*\*)\s*\)\s*)?'
    r'"([^"]+)"')
_WEBGETVAR_ASSIGN = re.compile(
    r'(\w+)\s*=\s*(?:\(\s*(?:_BYTE|char|const\s+char)\s*\*\s*\)\s*)?'
    r'websGetVar\s*\(\s*[^,]+,\s*(?:\(\s*(?:int|char\s*\*)\s*\)\s*)?'
    r'"([^"]+)"')
_ALIAS_IF = re.compile(r'if\s*\(\s*!?\s*\*?\s*(\w+)\s*(?:\)|&&|\|\|)')
_ATOI_ASSIGN = re.compile(r'(\w+)\s*=\s*atoi\s*\(\s*(\w+)\s*\)')
_NUM_CMP = re.compile(r'\b(\w+)\s*(==|!=|<=|>=|<|>)\s*(\d+)\b')
_STRCMP = re.compile(
    r'!?\s*strcmp\s*\(\s*(\w+)\s*,\s*(?:\(\s*const\s+char\s*\*\s*\)\s*)?'
    r'"([^"]*)"\s*\)')
_STRLEN = re.compile(r'strlen\s*\(\s*(\w+)\s*\)\s*>\s*(\d+)')


def guard_field_hints(chain: dict) -> dict:
    """Return field, literal, and length hints visible in one guard text."""
    guard = str((chain or {}).get("guard") or "")
    aliases: dict[str, str] = {}
    order: list[str] = []
    for variable, field in _GETTER.findall(guard):
        aliases.setdefault(variable, field)
        if field not in order:
            order.append(field)
    # Some handlers (e.g. Edimax) use websGetVar directly both for a truthy
    # selector (``if (*(_BYTE*)websGetVar(...))``) and for numeric selectors
    # read through atoi.  Capture the selector fields and their comparison
    # literals so guard-field probes can synthesize the guarded branch.
    for field in _WEBGETVAR_IF.findall(guard):
        if field not in order:
            order.append(field)
    for variable, field in _WEBGETVAR_ASSIGN.findall(guard):
        aliases.setdefault(variable, field)
    for variable in _ALIAS_IF.findall(guard):
        field = aliases.get(variable)
        if field and field not in order:
            order.append(field)
    literals: dict[str, list[str]] = {}
    for variable, literal in _STRCMP.findall(guard):
        field = aliases.get(variable)
        if field:
            if field not in order:
                order.append(field)
            values = literals.setdefault(field, [])
            if literal not in values:
                values.append(literal)
    numeric_aliases: dict[str, str] = {}
    for variable, source in _ATOI_ASSIGN.findall(guard):
        field = aliases.get(source)
        if field:
            numeric_aliases[variable] = field
    for variable, _operator, number in _NUM_CMP.findall(guard):
        field = numeric_aliases.get(variable)
        if not field:
            continue
        if field not in order:
            order.append(field)
        values = literals.setdefault(field, [])
        if number not in values:
            values.append(number)
    lengths: dict[str, int] = {}
    for variable, number in _STRLEN.findall(guard):
        field = aliases.get(variable)
        if field:
            lengths[field] = max(lengths.get(field, 0), int(number))
    return {"fields": order, "literals": literals, "lengths": lengths,
            "aliases": aliases}


def report_field_hints(report: dict, pseudocode: str | None = None) -> dict:
    """Aggregate field hints across all flow chains of one handler."""
    fields: list[str] = []
    literals: dict[str, list[str]] = {}
    lengths: dict[str, int] = {}
    flow = report.get("flow") or {}
    chains = flow.get("chains") or []
    for chain in chains:
        source = chain.get("source") or {}
        if str(source.get("api") or "").lower() == "websgetvar":
            names = []
            source_param = str(source.get("source_param") or "").strip()
            if source_param:
                names.append(source_param)
            for raw in source.get("arguments") or []:
                text = str(raw).strip()
                if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
                    names.append(text[1:-1])
            for field in names:
                if (field and field not in fields
                        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", field)):
                    fields.append(field)
        hint = guard_field_hints(chain)
        for field in hint["fields"]:
            if field not in fields:
                fields.append(field)
        for field, values in hint["literals"].items():
            bucket = literals.setdefault(field, [])
            for value in values:
                if value not in bucket:
                    bucket.append(value)
        for field, number in hint["lengths"].items():
            lengths[field] = max(lengths.get(field, 0), number)
        # Some guards begin after ``Var = websGetVar(...)`` (notably Edimax
        # setWAN), so the numeric selector alias cannot be resolved locally.
        # If the chain's source parameter is not itself mentioned in the guard,
        # treat unresolved atoi comparisons as selector literals for it.
        source_param = str(source.get("source_param") or "").strip()
        if source_param and source_param not in str(chain.get("guard") or ""):
            aliases = hint["aliases"]
            unresolved = {
                variable for variable, inner in _ATOI_ASSIGN.findall(
                    str(chain.get("guard") or ""))
                if inner not in aliases
            }
            for variable, _operator, number in _NUM_CMP.findall(
                    str(chain.get("guard") or "")):
                if variable not in unresolved:
                    continue
                bucket = literals.setdefault(source_param, [])
                if number not in bucket:
                    bucket.append(number)
    # Breakpoint code can be the only place recording a truthy selector such
    # as Edimax wiz_5in1_redirect's ``updateLogInPw_page`` condition.
    for breakpoint in flow.get("breakpoints") or []:
        code = str((breakpoint.get("location") or {}).get("code") or "")
        if not code:
            continue
        hint = guard_field_hints({"guard": code})
        for field in hint["fields"]:
            if field not in fields:
                fields.append(field)
        for field, values in hint["literals"].items():
            bucket = literals.setdefault(field, [])
            for value in values:
                if value not in bucket:
                    bucket.append(value)
    # A full function pseudocode (e.g. state.json evidence) can contain guards
    # that never made it into the shortened report chain/breakpoint snippets.
    if pseudocode:
        hint = guard_field_hints({"guard": str(pseudocode)})
        for field in hint["fields"]:
            if field not in fields:
                fields.append(field)
        for field, values in hint["literals"].items():
            bucket = literals.setdefault(field, [])
            for value in values:
                if value not in bucket:
                    bucket.append(value)
        for field, number in hint["lengths"].items():
            lengths[field] = max(lengths.get(field, 0), number)
    return {"fields": fields, "literals": literals, "lengths": lengths}


def field_candidates(report: dict, payload: str, *, source_param: str | None = None,
                     default_value: str = "AAAAA", max_candidates: int = 16,
                     pseudocode: str | None = None) -> list[dict[str, str]]:
    """Enumerate bounded form-field candidates using report-wide guard hints."""
    hints = report_field_hints(report, pseudocode=pseudocode)
    source = source_param or str((report.get("source") or {}).get("source_param") or "")
    fields = list(hints["fields"])
    if source and source not in fields:
        fields.append(source)
    literal_fields = [field for field in fields if hints["literals"].get(field)]
    if not literal_fields:
        return [{field: (payload if field == source else default_value)
                 for field in fields}]
    choices = [hints["literals"][field] for field in literal_fields]
    out: list[dict[str, str]] = []
    for combination in itertools.product(*choices):
        chosen = dict(zip(literal_fields, combination))
        fields_dict: dict[str, str] = {}
        for field in fields:
            if field == source:
                fields_dict[field] = payload
            elif field in chosen:
                fields_dict[field] = chosen[field]
            else:
                minimum = hints["lengths"].get(field, 4)
                fields_dict[field] = default_value[:max(len(default_value), minimum + 1)]
        out.append(fields_dict)
        if len(out) >= max_candidates:
            break
    return out


def pseudocode_from_state(state_path, function: str = "",
                          address: str = "") -> str:
    """Return the full pseudocode string for one handler from a state.json."""
    data = json.loads(Path(state_path).read_text(encoding="utf-8-sig"))
    want_addr = str(address or "").lower().replace("0x", "").strip()
    found: list[str] = []

    def walk(obj):
        if isinstance(obj, dict):
            for value in obj.values():
                walk(value)
        elif isinstance(obj, list):
            for value in obj:
                walk(value)
        elif isinstance(obj, str) and len(obj) > 80:
            low = obj.lower()
            if want_addr and f"address: 0x{want_addr}" in low:
                found.append(obj)
            elif function and f" {function}(" in obj:
                found.append(obj)

    walk(data)
    return max(found, key=len) if found else ""


__all__ = ["guard_field_hints", "report_field_hints", "field_candidates",
           "pseudocode_from_state"]

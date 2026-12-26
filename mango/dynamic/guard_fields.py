"""Small static-guard hint extractor for form field completion.

The dynamic runner normally sends only the source parameter.  On AC15
``formSetCfm`` a source value never reaches the guarded sprintf because the
guard first requires ``funcname == "save_list_data"`` and a value longer than
four for ``funcpara2``.  The relevant literal can be in an *earlier* flow chain
than the queued sink chain, so hints are aggregated over the whole report.

These best-effort candidates are only hints; they still need dynamic execution.
"""
from __future__ import annotations

import itertools
import re

_GETTER = re.compile(
    r'(\w+)\s*=\s*(?:[A-Za-z_]\w*\s*\()?'
    r'sub_2BA8C\s*\(\s*[^,]+,\s*(?:\(\s*(?:int|char\s*\*)\s*\)\s*)?'
    r'"([^"]+)"')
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
    literals: dict[str, list[str]] = {}
    for variable, literal in _STRCMP.findall(guard):
        field = aliases.get(variable)
        if field:
            values = literals.setdefault(field, [])
            if literal not in values:
                values.append(literal)
    lengths: dict[str, int] = {}
    for variable, number in _STRLEN.findall(guard):
        field = aliases.get(variable)
        if field:
            lengths[field] = max(lengths.get(field, 0), int(number))
    return {"fields": order, "literals": literals, "lengths": lengths,
            "aliases": aliases}


def report_field_hints(report: dict) -> dict:
    """Aggregate field hints across all flow chains of one handler."""
    fields: list[str] = []
    literals: dict[str, list[str]] = {}
    lengths: dict[str, int] = {}
    chains = (report.get("flow") or {}).get("chains") or []
    for chain in chains:
        source = chain.get("source") or {}
        if str(source.get("api") or "").lower() == "websgetvar":
            for raw in source.get("arguments") or []:
                text = str(raw).strip()
                if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
                    field = text[1:-1]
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
    return {"fields": fields, "literals": literals, "lengths": lengths}


def field_candidates(report: dict, payload: str, *, source_param: str | None = None,
                     default_value: str = "AAAAA", max_candidates: int = 16) -> list[dict[str, str]]:
    """Enumerate bounded form-field candidates using report-wide guard hints."""
    hints = report_field_hints(report)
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


__all__ = ["guard_field_hints", "report_field_hints", "field_candidates"]

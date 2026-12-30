"""Coverage-guided request corpus fuzzing (FirmAgent-inspired).

This is deliberately narrower than a full protocol fuzzer: it operates on the
URL-encoded source field already extracted by the dynamic pipeline.  The new
part is a bounded corpus loop: a request that reaches new basic-block PCs
becomes a parent for the next generation.  When a static report is supplied,
an opt-in guard-field stage also tries bounded multi-field form/query variants.
Results are coverage/readiness evidence, not a taint proof or a vulnerability
verdict.
"""
from __future__ import annotations

import json
import time

from mango.dynamic import dynamic_coverage, dynamic_rules
from mango.dynamic.request_oracle import typed_variants

SCHEMA = "mango-firmagent-fuzzer/1"


def _variant_text(variant: dict) -> str:
    value = variant.get("value")
    if variant.get("type") == "string":
        return str(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def mutations_for_value(value: str, *, max_length: int = 4096) -> list[tuple[str, str]]:
    """Deterministic high-value mutations for one URL-encoded source value."""
    base = str(value or "")
    limit = max(1, int(max_length))
    items: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(operator: str, candidate) -> None:
        text = str(candidate)
        if len(text) > limit:
            text = text[:limit]
        if text in seen:
            return
        seen.add(text)
        items.append((operator, text))

    for variant in typed_variants(base):
        add("type:" + str(variant.get("type")), _variant_text(variant))
    for operator, candidate in (
        ("empty", ""),
        ("one_byte", "A"),
        ("nul", "\x00"),
        ("nul_embedded", "A\x00B"),
        ("newline", "\n"),
        ("crlf", "\r\n"),
        ("slash", "/"),
        ("dotdot", "../../"),
        ("win_dotdot", "..\\..\\"),
        ("pct_dotdot", "%2e%2e%2f"),
        ("percent", "%"),
        ("format_s", "%s" * 16),
        ("format_x", "%08x." * 16),
        ("shell_sub", "$(id)"),
        ("backtick", "`id`"),
        ("brace", "{{7*7}}"),
        ("jndi", "${jndi:ldap://x}"),
        ("quote", "'"),
        ("dquote", '"'),
        ("json_array", "[]"),
        ("json_object", "{}"),
        ("json_null", "null"),
        ("json_true", "true"),
        ("max_a", "A" * limit),
        ("long_slash", "../" * 64),
    ):
        add(operator, candidate)
    if base:
        add("duplicate", (base * 2)[:limit])
        add("prefix_a", "A" + base)
        add("suffix_a", base + "A")
        if len(base) > 1:
            add("truncate_half", base[:len(base) // 2])
    return items


def _row_status(result: dict) -> str:
    if dynamic_rules.is_crash_code(result.get("exit")):
        return "crash"
    return "ok" if result.get("ok") else "error"


def fuzz_request(request: dict, *, arch: str, rootfs: str, binary: str,
                 host: str, port: int, bootstrap_path: str | None = None,
                 timeout: float = 8.0, dfilter: str | None = None,
                 pre_requests=None, max_candidates: int = 8,
                 max_generations: int = 2, max_corpus: int = 8,
                 max_length: int = 4096, initial_seen=None,
                 initial_edges=None,
                 tried_values=None, report: dict | None = None,
                 guard_field_limit: int = 0, collect=None, log=print) -> dict:
    """Run a bounded coverage-guided corpus loop around one source field.

    ``guard_field_limit`` enables bounded report-wide guard-field candidates
    (form/query only).  It is zero by default so existing source-value corpus
    callers keep their exact behaviour.  A missing report or unsupported
    channel is recorded in ``guard_field_error`` and never fabricates fields.
    """
    if collect is None:
        collect = dynamic_coverage.collect_for_request
    param = str(request.get("param") or "")
    result = {
        "schema": SCHEMA,
        "param": param,
        "base": None,
        "corpus": [],
        "attempts": [],
        "positive": False,
        "positive_attempts": [],
        "coverage_total": 0,
        "new_coverage": 0,
        "edge_coverage_total": 0,
        "new_edge_coverage": 0,
        "max_candidates": max(0, int(max_candidates)),
        "max_generations": max(0, int(max_generations)),
        "max_corpus": max(1, int(max_corpus)),
        "guard_field_limit": max(0, int(guard_field_limit)),
        "guard_field_error": "",
        "error": "",
    }
    if not param:
        result["error"] = "request has no param"
        return result
    from mango.dynamic.dynamic_coverage_feedback import with_value
    started = time.monotonic()
    base_value = str(request.get("value") or "")
    seen = set(initial_seen or [])
    initial_count = len(seen)
    seen_edges = set(initial_edges or [])
    initial_edge_count = len(seen_edges)

    def _collect(candidate):
        return collect(
            candidate, arch=arch, rootfs=rootfs, binary=binary,
            host=host, port=port, bootstrap_path=bootstrap_path,
            timeout=timeout, dfilter=dfilter, pre_requests=pre_requests)

    guard_limit = result["guard_field_limit"]
    guard_enabled = (guard_limit > 0 and isinstance(report, dict)
                     and bool(report))
    if guard_limit > 0 and not guard_enabled:
        result["guard_field_error"] = (
            "guard-field mutations requested but report is missing")

    def _guard_requests(parent):
        """Return (dedupe key, fields, request) guard completions for a parent."""
        if not guard_enabled:
            return []
        channel = str(parent["request"].get("channel") or "form").lower()
        if channel not in ("form", "query"):
            result["guard_field_error"] = (
                "guard-field mutations require form or query channel; "
                f"got {channel}")
            return []
        try:
            from mango.dynamic.dynamic_poc_assist import build_candidate_request
            from mango.dynamic.guard_fields import field_candidates
            variants = field_candidates(
                report, str(parent.get("value") or ""),
                source_param=param or None, max_candidates=guard_limit)
        except Exception as exc:                          # noqa: BLE001
            result["guard_field_error"] = f"{type(exc).__name__}: {exc}"
            return []
        out = []
        for fields in variants:
            if not isinstance(fields, dict):
                continue
            fields = {str(key): str(value) for key, value in fields.items()}
            if not any(key != param for key in fields):
                continue
            try:
                candidate = build_candidate_request(
                    parent["request"],
                    {"param": param, "value": str(parent.get("value") or ""),
                     "fields": fields})
            except Exception as exc:                      # noqa: BLE001
                result["guard_field_error"] = f"{type(exc).__name__}: {exc}"
                continue
            fingerprint = "guard|" + str(parent.get("value") or "") + "|" \
                + json.dumps(fields, sort_keys=True, ensure_ascii=False)
            out.append((fingerprint, fields, candidate))
        return out

    if initial_seen is None:
        try:
            base = _collect(request)
        except Exception as exc:                          # noqa: BLE001
            result["error"] = f"base coverage collection failed: {type(exc).__name__}: {exc}"
            return result
        base_pcs = set(base.get("pcs") or [])
        base_edges = set(base.get("edges") or [])
        result["base"] = {
            "status": _row_status(base), "pcs": len(base_pcs),
            "edges": len(base_edges),
            "bytes": base.get("bytes"), "exit": base.get("exit"),
            "error": base.get("error") or "",
        }
        if _row_status(base) == "crash":
            result["positive"] = True
            result["positive_attempts"].append({
                "id": 0, "parent_id": None, "generation": 0,
                "operator": "base", "value_preview": base_value[:120],
                "status": "crash", "exit": base.get("exit"),
            })
            result["coverage_total"] = len(base_pcs)
            result["new_coverage"] = len(base_pcs)
            seen_edges |= base_edges
            result["edge_coverage_total"] = len(seen_edges)
            result["new_edge_coverage"] = len(seen_edges) - initial_edge_count
            result["elapsed_s"] = round(time.monotonic() - started, 2)
            return result
        if not base.get("ok"):
            result["error"] = base.get("error") or "base coverage collection failed"
            return result
        seen |= base_pcs
        seen_edges |= base_edges
    else:
        result["base"] = {
            "status": "seeded", "pcs": len(seen),
            "edges": len(seen_edges), "skipped": True,
        }

    corpus_internal = [{
        "id": 0, "parent_id": None, "generation": 0,
        "operator": "base", "request": request, "value": base_value,
        "pcs": len(seen), "edges": len(seen_edges),
    }]
    tried = set(str(item) for item in (tried_values or []) if item is not None)
    tried.add(base_value)
    tried_guard_source = set()
    tried_guard_fields = set()
    next_id = 1
    budget = result["max_candidates"]
    for generation in range(1, result["max_generations"] + 1):
        if result["positive"] or len(result["attempts"]) >= budget:
            break
        parents = list(corpus_internal)
        added = 0
        for parent in parents:
            for fingerprint, fields, guard_request in _guard_requests(parent):
                if len(result["attempts"]) >= budget:
                    break
                if fingerprint in tried_guard_fields:
                    continue
                tried_guard_fields.add(fingerprint)
                try:
                    got = _collect(guard_request)
                except Exception as exc:                  # noqa: BLE001
                    result["attempts"].append({
                        "parent_id": parent["id"], "generation": generation,
                        "operator": "guard_field", "fields": fields,
                        "value_preview": str(parent.get("value") or "")[:120],
                        "value_length": len(str(parent.get("value") or "")),
                        "status": "error",
                        "error": f"{type(exc).__name__}: {exc}",
                    })
                    continue
                pcs = set(got.get("pcs") or [])
                new_pcs = pcs - seen
                seen |= pcs
                edges = set(got.get("edges") or [])
                new_edges = edges - seen_edges
                seen_edges |= edges
                status = _row_status(got)
                attempt = {
                    "parent_id": parent["id"], "generation": generation,
                    "operator": "guard_field", "fields": fields,
                    "value_preview": str(parent.get("value") or "")[:120],
                    "value_length": len(str(parent.get("value") or "")),
                    "pcs": len(pcs), "new_pcs": len(new_pcs),
                    "edges": len(edges), "new_edges": len(new_edges),
                    "status": status, "exit": got.get("exit"),
                    "bytes": got.get("bytes"),
                    "error": got.get("error") or "",
                }
                result["attempts"].append(attempt)
                log(f"      corpus {parent['id']} g{generation} guard_field "
                    f"{sorted(fields)}: pcs={len(pcs)} new={len(new_pcs)} "
                    f"edges={len(edges)} new_edges={len(new_edges)} "
                    f"status={status}")
                if status == "crash":
                    result["positive"] = True
                    result["positive_attempts"].append(
                        {"id": len(result["attempts"]), **attempt})
                    break
                if ((new_pcs or new_edges)
                        and len(corpus_internal) < result["max_corpus"]):
                    corpus_internal.append({
                        "id": next_id, "parent_id": parent["id"],
                        "generation": generation, "operator": "guard_field",
                        "request": guard_request, "value": parent["value"],
                        "fields": fields, "pcs": len(pcs),
                        "edges": len(edges),
                    })
                    next_id += 1
                    added += 1
            if result["positive"] or len(result["attempts"]) >= budget:
                break
            for operator, new_value in mutations_for_value(
                    parent["value"], max_length=max_length):
                if len(result["attempts"]) >= budget:
                    break
                parent_fields = parent.get("fields")
                if parent_fields:
                    source_key = "source|" + new_value + "|" \
                        + json.dumps(parent_fields, sort_keys=True,
                                     ensure_ascii=False)
                    if source_key in tried_guard_source:
                        continue
                    tried_guard_source.add(source_key)
                else:
                    if new_value in tried:
                        continue
                    tried.add(new_value)
                try:
                    candidate = with_value(parent["request"], new_value)
                except Exception as exc:                  # noqa: BLE001
                    result["attempts"].append({
                        "parent_id": parent["id"], "generation": generation,
                        "operator": operator,
                        **({"fields": parent_fields} if parent_fields else {}),
                        "value_preview": new_value[:120],
                        "value_length": len(new_value),
                        "status": "error",
                        "error": f"{type(exc).__name__}: {exc}",
                    })
                    continue
                try:
                    got = _collect(candidate)
                except Exception as exc:                  # noqa: BLE001
                    result["attempts"].append({
                        "parent_id": parent["id"], "generation": generation,
                        "operator": operator,
                        **({"fields": parent_fields} if parent_fields else {}),
                        "value_preview": new_value[:120],
                        "value_length": len(new_value),
                        "status": "error",
                        "error": f"{type(exc).__name__}: {exc}",
                    })
                    continue
                pcs = set(got.get("pcs") or [])
                new_pcs = pcs - seen
                seen |= pcs
                edges = set(got.get("edges") or [])
                new_edges = edges - seen_edges
                seen_edges |= edges
                status = _row_status(got)
                attempt = {
                    "parent_id": parent["id"], "generation": generation,
                    "operator": operator,
                    **({"fields": parent_fields} if parent_fields else {}),
                    "value_preview": new_value[:120],
                    "value_length": len(new_value),
                    "pcs": len(pcs), "new_pcs": len(new_pcs),
                    "edges": len(edges), "new_edges": len(new_edges),
                    "status": status, "exit": got.get("exit"),
                    "bytes": got.get("bytes"),
                    "error": got.get("error") or "",
                }
                result["attempts"].append(attempt)
                log(f"      corpus {parent['id']} g{generation} "
                    f"{operator}: pcs={len(pcs)} new={len(new_pcs)} "
                    f"edges={len(edges)} new_edges={len(new_edges)} "
                    f"status={status}")
                if status == "crash":
                    result["positive"] = True
                    result["positive_attempts"].append(
                        {"id": len(result["attempts"]), **attempt})
                    break
                if ((new_pcs or new_edges)
                        and len(corpus_internal) < result["max_corpus"]):
                    corpus_internal.append({
                        "id": next_id, "parent_id": parent["id"],
                        "generation": generation, "operator": operator,
                        "request": candidate, "value": new_value,
                        **({"fields": parent_fields} if parent_fields else {}),
                        "pcs": len(pcs), "edges": len(edges),
                    })
                    next_id += 1
                    added += 1
            if result["positive"] or len(result["attempts"]) >= budget:
                break
        if not added:
            break
    result["corpus"] = []
    for item in corpus_internal:
        row = {
            "id": item["id"], "parent_id": item["parent_id"],
            "generation": item["generation"], "operator": item["operator"],
            "value_preview": item["value"][:120],
            "value_length": len(item["value"]), "pcs": item["pcs"],
        }
        if item.get("fields") is not None:
            row["fields"] = item["fields"]
        if item.get("edges") is not None:
            row["edges"] = item["edges"]
        result["corpus"].append(row)
    result["coverage_total"] = len(seen)
    result["new_coverage"] = len(seen) - initial_count
    result["edge_coverage_total"] = len(seen_edges)
    result["new_edge_coverage"] = len(seen_edges) - initial_edge_count
    result["elapsed_s"] = round(time.monotonic() - started, 2)
    return result


__all__ = ["SCHEMA", "mutations_for_value", "fuzz_request"]

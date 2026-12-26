"""Roadblock -> intervention catalog adapted from Greenhouse (USENIX Sec'23).

The catalog is intentionally separate from prompt text and from the executor:
it records what Greenhouse calls a *roadblock*, which intervention it applies
(fulfill or bypass), and which AdapterExecutor step kinds can express it in
our qemu-user/chroot workflow.

Source (read-only reference, not vendored here):
  https://github.com/sefcom/greenhouse
  Greenhouse/gh.py, Greenhouse/backend/Planter.py, TraceParser.py
"""
from __future__ import annotations

import json
from pathlib import Path

CATALOG_PATH = Path(__file__).with_name("runtime_interventions.json")

# Keep in sync with AdapterExecutor.step_* in adapter_executor.py.
ALLOWED_STEP_KINDS = frozenset({
    "mkdir", "symlink", "symlink_glob", "copy_file", "copy_tree",
    "copy_host_file", "patch_file", "write_text", "chroot_exec",
    "start_process", "wait_port", "wait_path", "http_request",
    "ensure_dummy_interface",
})


def load_interventions(path=None) -> list[dict]:
    p = Path(path) if path else CATALOG_PATH
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("runtime_interventions.json must contain a list")
    return data


def validate_interventions(catalog: list[dict] | None = None) -> list[str]:
    """Return a list of human-readable validation errors (empty means valid)."""
    entries = load_interventions() if catalog is None else catalog
    errors: list[str] = []
    seen: set[str] = set()
    for i, item in enumerate(entries):
        where = f"entry[{i}] {item.get('id')!r}"
        for key in ("id", "roadblock", "description", "greenhouse_source",
                    "mode", "step_kinds", "support"):
            if key not in item:
                errors.append(f"{where}: missing {key}")
        if item.get("id") in seen:
            errors.append(f"{where}: duplicate id")
        seen.add(item.get("id"))
        if item.get("mode") not in ("fulfill", "bypass"):
            errors.append(f"{where}: mode must be fulfill/bypass")
        if item.get("support") not in ("full", "partial", "gap"):
            errors.append(f"{where}: support must be full/partial/gap")
        for kind in item.get("step_kinds") or []:
            if kind not in ALLOWED_STEP_KINDS:
                errors.append(f"{where}: unknown step kind {kind!r}")
    return errors


def get_intervention(intervention_id: str) -> dict | None:
    return next((x for x in load_interventions() if x.get("id") == intervention_id), None)


def by_roadblock(roadblock: str) -> dict | None:
    return next((x for x in load_interventions()
                 if x.get("roadblock") == roadblock), None)


def coverage_summary() -> dict:
    entries = load_interventions()
    counts = {level: 0 for level in ("full", "partial", "gap")}
    by_mode = {"fulfill": 0, "bypass": 0}
    for e in entries:
        counts[e.get("support", "gap")] = counts.get(e.get("support", "gap"), 0) + 1
        by_mode[e.get("mode", "fulfill")] = by_mode.get(e.get("mode", "fulfill"), 0) + 1
    return {"total": len(entries), "support": counts, "mode": by_mode}


def prompt_digest(include_gaps: bool = True) -> str:
    """Compact list for prompts: roadblock, mode, step kinds, support."""
    lines = []
    for e in load_interventions():
        if not include_gaps and e.get("support") == "gap":
            continue
        kinds = ",".join(e.get("step_kinds") or []) or "-"
        lines.append(f"{e['roadblock']}|{e['mode']}|{kinds}|{e['support']}")
    return "\n".join(lines)


def intervention_ids_for_auto_reason(reason: str | None) -> list[str]:
    """Map a DeepSeekAnalyst auto-repair reason to catalog ids (audit only).

    ``auto_notes`` predates this catalog and includes Mango-specific actions
    that have no Greenhouse equivalent; those intentionally map to [] rather
    than to a misleading id.
    """
    if not reason:
        return []
    ids: list[str] = []
    for e in load_interventions():
        if reason in (e.get("mango_auto_reasons") or []):
            ids.append(e["id"])
            continue
        if any(reason.startswith(p)
               for p in (e.get("mango_auto_prefixes") or [])):
            ids.append(e["id"])
    return list(dict.fromkeys(ids))

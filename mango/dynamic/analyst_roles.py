"""Read-only fault manager -> specialist routing (FirmCure A.R.I first slice).

This is deterministic routing, not an autonomous agent.  The Manager never
mutates the adapter; it only reads execution evidence and names the specialist
best suited for the next repair attempt.
"""
from __future__ import annotations

import hashlib
import json

from mango.dynamic.runtime_blockers import extract_runtime_blockers

SCHEMA = "mango-analyst-diagnosis/1"

SPECIALISTS = {
    "FileExpert": {
        "handles": ["missing_path", "path_type_conflict", "permission_denied",
                    "no_space"],
    },
    "EnvironmentExpert": {
        "handles": ["executable_missing", "qemu_arch_mismatch",
                    "missing_loader", "missing_mtd_device",
                    "missing_nvram_device"],
    },
    "NetworkExpert": {
        "handles": ["waiting_port", "port_in_use"],
    },
    "ProcessExpert": {
        "handles": ["blocked_process", "missing_cfmd_socket"],
    },
    "RequestSchemaExpert": {
        "handles": ["invalid_input"],
    },
    "GenericExpert": {
        "handles": ["unclassified"],
    },
}

_KIND_TO_SPECIALIST = {
    kind: name for name, desc in SPECIALISTS.items()
    for kind in desc["handles"]
}

SPECIALIST_GUIDANCE = {
    "FileExpert": "Focus on missing files/dirs, path conflicts and permissions. "
                  "Create/fix only the failing path; do not rewrite working steps.",
    "EnvironmentExpert": "Focus on qemu architecture, ELF loader, mtd/nvram "
                         "devices and host-source setup. Use a minimal runtime "
                         "probe only when rootfs evidence supports it.",
    "NetworkExpert": "Focus on interfaces, IP/host, listen port and timeout; "
                     "use ensure_dummy_interface / wait_port correctly.",
    "ProcessExpert": "Focus on daemon lifecycle: foreground blocking vs "
                     "start_process, cfmd/child sockets, dependencies and waits.",
    "RequestSchemaExpert": "Focus on request schema/types (integer, bool, null, "
                           "array, object); invalid input is not a no-crash result.",
    "GenericExpert": "Use shell diagnostics and submit the smallest adapter change.",
}


def _signature(result: dict, blockers: list[dict]) -> str:
    payload = {
        "status": result.get("status"),
        "failed_action": result.get("failed_action"),
        "blockers": [(b.get("kind"), b.get("resource")) for b in blockers[:3]],
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True,
                                     ensure_ascii=False).encode("utf-8")).hexdigest()[:16]


def diagnose_fault(result: dict) -> dict:
    """Return read-only diagnosis: fault types, blockers, specialist, signature."""
    blockers = extract_runtime_blockers(result)
    text = json.dumps(result, ensure_ascii=False).lower()
    fault_types = []
    for b in blockers:
        kind = b.get("kind")
        if kind and kind not in fault_types:
            fault_types.append(kind)
    invalid_input = ("invalid string member value" in text
                     or "_errorinvalidinput" in text
                     or "invalid member value" in text)
    if invalid_input and "invalid_input" not in fault_types:
        fault_types.append("invalid_input")

    specialist = "GenericExpert"
    for kind in fault_types:
        specialist = _KIND_TO_SPECIALIST.get(kind, specialist)
        if specialist != "GenericExpert":
            break
    return {
        "schema": SCHEMA,
        "specialist": specialist,
        "fault_types": fault_types,
        "blockers": blockers,
        "signature": _signature(result, blockers),
        "guidance": SPECIALIST_GUIDANCE[specialist],
    }

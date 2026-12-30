"""Structured blockers from a Firmwell-style init-runtime observation.

The init probe has three evidence sources: process states, the target wait
result, and the captured init logs.  This module normalises all three into
``{kind, resource, evidence, layer, tier_hint, roadblock}`` records and maps
them to Greenhouse/FirmCurE-style intervention candidates where possible.
It never fabricates a kernel-level fix for a user-space adapter.
"""
from __future__ import annotations

import re

from mango.dynamic.runtime_blockers import extract_runtime_blockers
from mango.dynamic.runtime_interventions import by_roadblock

SCHEMA = "mango-init-blockers/1"
INTERVENTION_SCHEMA = "mango-init-interventions/1"


def _step_log(step: dict) -> str:
    direct = step.get("direct_process") if isinstance(step, dict) else {}
    return str((direct or {}).get("log_tail") or "")


def _extra_log_blockers(log: str, *, source: str) -> list[dict]:
    text = str(log or "")
    out = []
    for match in re.finditer(
            r"no such file or directory:\s*(/[^\s'\"]+)", text, re.I):
        path = match.group(1).rstrip(".,;")
        kind = ("missing_kernel_debugfs_path"
                if path.startswith("/sys/kernel/debug/") else "missing_path")
        out.append({
            "kind": kind, "resource": path,
            "evidence": match.group(0)[:300], "source": source,
        })
    if re.search(r"generic netlink", text, re.I):
        line = next((ln.strip() for ln in text.splitlines()
                     if "generic netlink" in ln.lower()), "generic netlink")
        out.append({
            "kind": "generic_netlink_unavailable",
            "resource": "generic_netlink",
            "evidence": line[:300], "source": source,
        })
    if re.search(r"function not implemented", text, re.I):
        line = next((ln.strip() for ln in text.splitlines()
                     if "function not implemented" in ln.lower()),
                    "Function not implemented")
        out.append({
            "kind": "syscall_not_implemented", "resource": "kernel_syscall",
            "evidence": line[:300], "source": source,
        })
    if re.search(r"could not open\s+/proc/net/vlan/config", text, re.I):
        line = next((ln.strip() for ln in text.splitlines()
                     if "/proc/net/vlan/config" in ln),
                    "Could not open /proc/net/vlan/config")
        resource = "8021q" if "8021q" in text.lower() else "/proc/net/vlan/config"
        out.append({
            "kind": "missing_kernel_module", "resource": resource,
            "evidence": line[:300], "source": source,
        })
    for match in re.finditer(r"interface\s+([^\s!]+)\s+does not exist",
                             text, re.I):
        out.append({
            "kind": "missing_network_device",
            "resource": match.group(1)[:120],
            "evidence": match.group(0)[:300], "source": source,
        })
    if re.search(r"SIOCSIFHWADDR:\s*No such device|"
                 r"SIOCGIFFLAGS:\s*No such device", text, re.I):
        line = next((ln.strip() for ln in text.splitlines()
                     if "SIOCSIFHWADDR" in ln or "SIOCGIFFLAGS" in ln),
                    "No such device")
        out.append({
            "kind": "missing_network_device", "resource": "net_device",
            "evidence": line[:300], "source": source,
        })
    for match in re.finditer(
            r"depmod:\s*ERROR:\s*could not open directory\s+"
            r"(/lib/modules/[^\s:]+)", text, re.I):
        out.append({
            "kind": "missing_kernel_modules",
            "resource": match.group(1).rstrip(".,;"),
            "evidence": match.group(0)[:300], "source": source,
        })
    if re.search(r"mount point not mounted or bad option", text, re.I):
        line = next((ln.strip() for ln in text.splitlines()
                     if "mount point not mounted" in ln.lower()),
                    "mount failed")
        out.append({
            "kind": "mount_failure", "resource": "rootfs_mount",
            "evidence": line[:300], "source": source,
        })
    return out


def _decorate(item: dict) -> dict:
    kind = str(item.get("kind") or "unclassified")
    resource = str(item.get("resource") or "")
    lower = resource.lower()
    layer, tier, roadblock = "runtime", "A", None
    if kind in ("unreaped_zombie", "io_wait", "stopped"):
        roadblock = "blocking_wait_or_premature_exit"
    elif kind == "wait_timeout":
        layer, tier = "runtime", "A"
    elif kind in ("missing_loader",):
        layer, tier, roadblock = "user_space", "A", "missing_library"
    elif kind in ("missing_cfmd_socket",):
        layer, tier, roadblock = "user_space", "A", "missing_file"
    elif kind in ("executable_missing",):
        layer, tier, roadblock = "user_space", "A", "missing_file"
    elif kind in ("missing_path", "missing_directory"):
        if lower.startswith(("/sys/kernel/", "/proc/", "/lib/modules")):
            layer, tier = "kernel_or_driver", "B"
        elif lower.startswith("/dev/"):
            layer, tier, roadblock = "device_or_kernel", "A_or_B", "device_file_missing"
        else:
            layer, tier, roadblock = "user_space", "A", "missing_file"
    elif kind in ("missing_kernel_debugfs_path",):
        layer, tier = "kernel_or_driver", "B"
    elif kind in ("missing_nvram_device", "missing_mtd_device"):
        layer, tier, roadblock = "device_or_kernel", "A_or_B", "device_file_missing"
    elif kind in ("generic_netlink_unavailable",
                  "syscall_not_implemented", "missing_kernel_module",
                  "missing_kernel_modules", "mount_failure"):
        layer, tier = "kernel_or_driver", "B"
    elif kind == "missing_network_device":
        layer, tier, roadblock = "device_or_kernel", "A_or_B", "missing_network_interface"
    elif kind == "qemu_arch_mismatch":
        layer, tier = "user_space", "A"
    return {
        **item,
        "layer": layer,
        "tier_hint": tier,
        "roadblock": roadblock,
        "requires_tier_b": tier == "B",
    }


def _dedupe(items: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for item in items:
        key = (item.get("kind"), item.get("resource"))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def extract_init_runtime_blockers(result: dict, *, limit: int = 24) -> list[dict]:
    result = result if isinstance(result, dict) else {}
    raw = []
    wait = result.get("wait")
    if isinstance(wait, dict) and wait.get("requested") and \
            wait.get("satisfied") is False:
        elapsed = wait.get("elapsed_s")
        polls = wait.get("polls")
        for condition in wait.get("conditions") or []:
            if condition.get("satisfied"):
                continue
            if condition.get("kind") == "port":
                host = str(condition.get("host") or "*")
                resource = f"tcp:{host}:{condition.get('port')}"
            elif condition.get("kind") == "path":
                resource = str(condition.get("path") or "")
            else:
                resource = str(condition.get("kind") or "")
            raw.append({
                "kind": "wait_timeout", "resource": resource,
                "evidence": (f"init runtime wait not satisfied after "
                             f"{elapsed}s ({polls} polls)"),
                "source": "wait",
            })
    final = result.get("final_runtime") if isinstance(
        result.get("final_runtime"), dict) else {}
    for item in final.get("blockers") or result.get("blockers") or []:
        if isinstance(item, dict):
            raw.append({**item, "source": "process"})
    steps = result.get("steps") or []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        log = _step_log(step)
        if not log.strip():
            continue
        synthetic = {
            "status": "executed",
            "history": [{
                "step": {"kind": "start_process",
                         "args": {"argv": step.get("argv") or []}},
                "result": {"ok": True, "output": log, "stderr": log,
                           "returncode": (step.get("direct_process") or {}).get(
                               "returncode")},
            }],
        }
        for item in extract_runtime_blockers(synthetic, limit=limit):
            raw.append({**item, "source": f"log:{index}"})
        raw.extend(_extra_log_blockers(log, source=f"log:{index}"))
    blockers = _dedupe([_decorate(item) for item in raw])
    # If one concrete interface name was found, drop the less useful
    # generic "net_device" duplicate from the same log.
    concrete = {
        item["resource"] for item in blockers
        if item["kind"] == "missing_network_device"
        and item["resource"] != "net_device"
    }
    if concrete:
        blockers = [
            item for item in blockers
            if not (item["kind"] == "missing_network_device"
                    and item["resource"] == "net_device")
        ]
    return blockers[:limit]


def summarize_init_blockers(blockers: list[dict]) -> dict:
    summary = {"total": len(blockers), "by_layer": {}, "by_tier": {},
               "requires_tier_b": 0, "by_kind": {}}
    for item in blockers or []:
        layer = str(item.get("layer") or "unknown")
        tier = str(item.get("tier_hint") or "unknown")
        kind = str(item.get("kind") or "unknown")
        summary["by_layer"][layer] = summary["by_layer"].get(layer, 0) + 1
        summary["by_tier"][tier] = summary["by_tier"].get(tier, 0) + 1
        summary["by_kind"][kind] = summary["by_kind"].get(kind, 0) + 1
        if item.get("requires_tier_b"):
            summary["requires_tier_b"] += 1
    return summary


def suggest_init_interventions(blockers: list[dict]) -> list[dict]:
    """Return deterministic candidates; never turn a kernel blocker into a hack."""
    candidates = []
    seen_roadblocks = set()
    tier_b = []
    for item in blockers or []:
        if item.get("requires_tier_b"):
            tier_b.append({
                "kind": item.get("kind"), "resource": item.get("resource"),
                "evidence": item.get("evidence"),
            })
            continue
        roadblock = item.get("roadblock")
        if not roadblock or roadblock in seen_roadblocks:
            continue
        entry = by_roadblock(roadblock)
        if not entry:
            continue
        seen_roadblocks.add(roadblock)
        candidates.append({
            "action": "consider_intervention",
            "roadblock": roadblock,
            "intervention_id": entry.get("id"),
            "mode": entry.get("mode"),
            "step_kinds": entry.get("step_kinds") or [],
            "support": entry.get("support"),
            "blocker_kind": item.get("kind"),
            "resource": item.get("resource"),
            "evidence": item.get("evidence"),
            "tier_hint": item.get("tier_hint"),
            **({"caveat": "A_or_B dependency: try at most one user-space "
                          "intervention and verify; it may require tier B"}
               if item.get("tier_hint") == "A_or_B" else {}),
        })
    if tier_b:
        candidates.append({
            "action": "escalate_tier_b",
            "reason": ("kernel/driver dependency cannot be reliably satisfied "
                       "inside qemu-user/chroot"),
            "blockers": tier_b[:12],
        })
    return candidates


def deterministic_init_steps(blockers: list[dict], adapter=None,
                             *, rootfs=None, limit: int = 1) -> list[dict]:
    """Return one safe, reversible user-space step for an init blocker.

    Device placeholders under ``/dev/mtd*`` and ``/dev/mf_*`` are generated
    automatically.  When ``rootfs`` is supplied, missing loader/library
    blockers are also resolved by a symlink to an existing copy inside the
    same rootfs.  No host library of another architecture is copied and no
    missing library is invented.  Everything else stays a prompt candidate.
    """
    existing = set()
    for action in (adapter or {}).get("actions") or []:
        if not isinstance(action, dict):
            continue
        for step in action.get("steps") or []:
            if not isinstance(step, dict):
                continue
            if step.get("kind") not in ("write_text", "copy_file",
                                         "copy_host_file"):
                if step.get("kind") == "symlink":
                    link = (step.get("args") or {}).get("link")
                    if link:
                        existing.add(str(link))
                continue
            path = (step.get("args") or {}).get("path")
            if path:
                existing.add(str(path))
    out = []
    for item in blockers or []:
        path = str(item.get("resource") or "")
        if item.get("kind") == "missing_path":
            if not path.startswith(("/dev/mtd", "/dev/mf_")):
                if not rootfs or ".so" not in path.rsplit("/", 1)[-1]:
                    continue
            else:
                if ".." in path.split("/") or path in existing:
                    continue
                out.append({
                    "kind": "write_text",
                    "args": {"path": path, "text": ""},
                })
                existing.add(path)
                if len(out) >= limit:
                    break
                continue
        elif item.get("kind") != "missing_loader":
            continue
        if not rootfs:
            continue
        if ".." in path.split("/") or path in existing:
            continue
        from mango.dynamic import elf_dependencies
        steps = elf_dependencies.missing_dependency_steps(
            rootfs, [path], limit=max(1, int(limit) - len(out)))
        for step in steps:
            link = str((step.get("args") or {}).get("link") or "")
            if not link or link in existing:
                continue
            out.append(step)
            existing.add(link)
            if len(out) >= limit:
                break
        if len(out) >= limit:
            break
    return out

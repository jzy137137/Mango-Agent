"""Canonical conditions for comparing dynamic runs.

Two runs are only comparable when the binary, adapter, runtime and dynamic
switches are equivalent.  This module records those conditions explicitly
instead of letting a result field such as ``strict`` hide a profile-assisted
execution.  Missing inputs stay visible as ``unknown_conditions``; they are
never silently treated as equal.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

SCHEMA = "mango-run-conditions/1"
TIER_QEMU_USER = "qemu-user-chroot"
INIT_PROBE_DEFAULTS = {
    "timeout": 8.0,
    "settle": 2.0,
    "max_commands": 8,
    "wait_timeout": 20.0,
}

SAME_VERIFIED = "same_verified"
CONDITIONS_DIFFER = "conditions_differ"
UNKNOWN_CONDITIONS = "unknown_conditions"


def _sha256_path(path) -> str:
    source = Path(str(path))
    if not source.is_file():
        return ""
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_digest(value) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _qemu_versions(arch: str, rootfs="") -> list[str]:
    """Best-effort version read for the emulator used by the current tier.

    The result is recorded, not guessed.  If no emulator can be identified,
    the condition remains unknown and comparisons report unknown_conditions.
    """
    found: list[str] = []
    names = []
    if arch:
        names = [f"qemu-{arch}-static", f"qemu-{arch}"]
        aliases = {
            "armel": ("qemu-arm-static", "qemu-arm"),
            "armeb": ("qemu-armeb-static", "qemu-armeb"),
        }
        names.extend(aliases.get(str(arch), ()))
    seen: set[str] = set()
    for name in names:
        path = shutil.which(name)
        if path:
            seen.add(str(Path(path).resolve()))
        if rootfs:
            for sub in ("", "usr/bin", "bin", "usr/local/bin"):
                base = Path(str(rootfs))
                candidate = base / sub / name if sub else base / name
                if candidate.is_file():
                    seen.add(str(candidate.resolve()))
    for path in sorted(seen):
        try:
            completed = subprocess.run(
                [path, "--version"], capture_output=True, text=True,
                timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        line = (completed.stdout or completed.stderr or "").strip().splitlines()
        if line:
            found.append(line[0].strip())
    return sorted(set(found))


def _pre_requests_digest(pre_requests) -> str:
    items = [item for item in (pre_requests or []) if isinstance(item, dict)]
    return _canonical_digest(items)


def _adapter_digest(adapter) -> str:
    if not isinstance(adapter, dict):
        return ""
    return _canonical_digest(adapter)


def _missing_fields(canonical: dict) -> list[str]:
    missing: list[str] = []
    for key in ("tier", "arch", "binary_sha256", "adapter_sha256"):
        if not canonical.get(key):
            missing.append(key)
    service = canonical.get("service") or {}
    if not service.get("host"):
        missing.append("service.host")
    if service.get("port") in (None, "", 0):
        missing.append("service.port")
    dynamic = canonical.get("dynamic") or {}
    for key in ("support_profile_enabled", "profiles_used",
                "coverage_feedback_enabled", "auto_endpoint",
                "service_identity_gate", "service_identity_record",
                "capture_log_enabled"):
        if dynamic.get(key) is None:
            missing.append(f"dynamic.{key}")
    if (dynamic.get("capture_log_enabled")
            and not dynamic.get("capture_log_path")):
        missing.append("dynamic.capture_log_path")
    auth = canonical.get("auth") or {}
    if auth.get("pre_requests_count") is None:
        missing.append("auth.pre_requests_count")
    if not auth.get("pre_requests_sha256"):
        missing.append("auth.pre_requests_sha256")
    runtime = canonical.get("runtime") or {}
    if not runtime.get("qemu_versions"):
        missing.append("runtime.qemu_versions")
    for key in ("timeout", "max_payloads"):
        if runtime.get(key) is None:
            missing.append(f"runtime.{key}")
    init_probe = canonical.get("init_probe") or {}
    for key in INIT_PROBE_DEFAULTS:
        if init_probe.get(key) is None:
            missing.append(f"init_probe.{key}")
    inputs = canonical.get("inputs") or {}
    for key in ("hints_used", "support_profile_used",
                "runtime_profiles_used", "profile_assisted",
                "init_runtime_probe_enabled", "runtime_assisted"):
        if inputs.get(key) is None:
            missing.append(f"inputs.{key}")
    return sorted(set(missing))


def _finalize(canonical: dict) -> dict:
    missing = _missing_fields(canonical)
    return {
        "schema": SCHEMA,
        "canonical": canonical,
        "digest": _canonical_digest(canonical),
        "missing": missing,
    }


def build_conditions(*, tier=TIER_QEMU_USER, rootfs="", binary="", arch="",
                     host="", port=80, adapter=None,
                     dynamic_support_profile_enabled=False,
                     dynamic_profiles_used=(), coverage_feedback=False,
                     auto_endpoint=True, auth_pre_requests=(),
                     timeout=4.0, max_payloads=6,
                     init_probe=None,
                     service_identity_gate=False,
                     service_identity_record=False,
                     capture_log=None,
                     qemu_versions=None) -> dict:
    """Capture the conditions known to the runner before pipeline metadata."""
    if qemu_versions is None:
        qemu_versions = _qemu_versions(str(arch or ""), rootfs)
    else:
        qemu_versions = sorted({str(item) for item in qemu_versions if item})
    pre = [item for item in (auth_pre_requests or []) if isinstance(item, dict)]
    probe_values = dict(INIT_PROBE_DEFAULTS)
    if isinstance(init_probe, dict):
        probe_values.update(init_probe)
    canonical = {
        "tier": str(tier or ""),
        "arch": str(arch or ""),
        "binary_sha256": _sha256_path(binary),
        "adapter_sha256": _adapter_digest(adapter),
        "service": {"host": str(host or ""), "port": port},
        "dynamic": {
            "support_profile_enabled": bool(dynamic_support_profile_enabled),
            "profiles_used": sorted({str(item) for item in
                                     (dynamic_profiles_used or []) if item}),
            "coverage_feedback_enabled": bool(coverage_feedback),
            "auto_endpoint": bool(auto_endpoint),
            "service_identity_gate": bool(service_identity_gate),
            "service_identity_record": bool(service_identity_record),
            "capture_log_enabled": bool(capture_log),
            "capture_log_path": str(capture_log) if capture_log else None,
        },
        "auth": {
            "pre_requests_count": len(pre),
            "pre_requests_sha256": _pre_requests_digest(pre),
        },
        "runtime": {
            "qemu_versions": qemu_versions,
            "timeout": float(timeout) if timeout is not None else None,
            "max_payloads": int(max_payloads) if max_payloads is not None else None,
        },
        "init_probe": {
            "timeout": (float(probe_values["timeout"])
                        if probe_values.get("timeout") is not None else None),
            "settle": (float(probe_values["settle"])
                       if probe_values.get("settle") is not None else None),
            "max_commands": (int(probe_values["max_commands"])
                             if probe_values.get("max_commands") is not None
                             else None),
            "wait_timeout": (float(probe_values["wait_timeout"])
                             if probe_values.get("wait_timeout") is not None
                             else None),
        },
        "inputs": {
            "hints_used": None,
            "hints_source": None,
            "support_profile_used": None,
            "runtime_profiles_used": None,
            "profile_assisted": None,
            "init_runtime_probe_enabled": None,
            "runtime_assisted": None,
        },
    }
    return _finalize(canonical)


def with_pipeline(conditions: dict, pipeline: dict) -> dict:
    """Merge discovery/hint flags from the pipeline and recompute the digest."""
    if not isinstance(conditions, dict):
        raise ValueError("run_conditions is missing")
    canonical = deepcopy(conditions.get("canonical"))
    if not isinstance(canonical, dict):
        raise ValueError("run_conditions.canonical is missing")
    pipeline = pipeline if isinstance(pipeline, dict) else {}
    hints = pipeline.get("hints")
    inputs = canonical.setdefault("inputs", {})
    inputs["hints_used"] = None if hints is None else bool(hints)
    inputs["hints_source"] = pipeline.get("hints_source")
    for key in ("support_profile_used", "runtime_profiles_used",
                "profile_assisted", "init_runtime_probe_enabled",
                "runtime_assisted"):
        inputs[key] = pipeline.get(key)
    return _finalize(canonical)


def from_result(result: dict) -> dict:
    """Read current conditions or derive the known subset of a legacy result."""
    if isinstance(result, dict):
        current = result.get("run_conditions")
        if isinstance(current, dict):
            canonical = current.get("canonical")
            if isinstance(canonical, dict):
                return _finalize(deepcopy(canonical))
    result = result if isinstance(result, dict) else {}
    pipeline = result.get("pipeline") if isinstance(result.get("pipeline"), dict) else {}
    coverage = (result.get("coverage_feedback")
                if isinstance(result.get("coverage_feedback"), dict) else {})
    hints = pipeline.get("hints")
    canonical = {
        "tier": result.get("execution_tier"),
        "arch": result.get("arch"),
        "binary_sha256": result.get("binary_sha256") or "",
        "adapter_sha256": "",
        "service": {"host": result.get("host") or "",
                    "port": result.get("port")},
        "dynamic": {
            "support_profile_enabled": result.get(
                "dynamic_support_profile_enabled"),
            "profiles_used": (result.get("dynamic_profiles_used")
                              if "dynamic_profiles_used" in result else None),
            "coverage_feedback_enabled": coverage.get("enabled"),
            "auto_endpoint": result.get("auto_endpoint"),
            "service_identity_gate": result.get("service_identity_gate"),
            "service_identity_record": result.get("service_identity_record"),
            "capture_log_enabled": result.get("capture_log_enabled"),
            "capture_log_path": result.get("capture_log_path"),
        },
        "auth": {"pre_requests_count": None, "pre_requests_sha256": ""},
        "runtime": {"qemu_versions": [], "timeout": None,
                    "max_payloads": None},
        "init_probe": {key: None for key in INIT_PROBE_DEFAULTS},
        "inputs": {
            "hints_used": None if hints is None else bool(hints),
            "hints_source": pipeline.get("hints_source"),
            "support_profile_used": pipeline.get("support_profile_used"),
            "runtime_profiles_used": pipeline.get("runtime_profiles_used"),
            "profile_assisted": pipeline.get("profile_assisted"),
            "init_runtime_probe_enabled": pipeline.get(
                "init_runtime_probe_enabled"),
            "runtime_assisted": pipeline.get("runtime_assisted"),
        },
    }
    return _finalize(canonical)


def _leaves(value, prefix=""):
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            yield from _leaves(item, name)
    else:
        yield prefix, value


def compare_conditions(a: dict, b: dict) -> dict:
    """Classify comparability without collapsing missing data into sameness."""
    a = from_result(a) if not (isinstance(a, dict) and
                                a.get("schema") == SCHEMA) else _finalize(
                                    deepcopy(a.get("canonical") or {}))
    b = from_result(b) if not (isinstance(b, dict) and
                                b.get("schema") == SCHEMA) else _finalize(
                                    deepcopy(b.get("canonical") or {}))
    missing = sorted(set(a.get("missing") or []) | set(b.get("missing") or []))
    differences: list[str] = []
    left = dict(_leaves(a.get("canonical") or {}))
    right = dict(_leaves(b.get("canonical") or {}))
    for key in sorted(set(left) | set(right)):
        if key in missing:
            continue
        if left.get(key) != right.get(key):
            differences.append(key)
    if differences:
        status = CONDITIONS_DIFFER
    elif missing:
        status = UNKNOWN_CONDITIONS
    else:
        status = SAME_VERIFIED
    return {
        "schema": SCHEMA,
        "status": status,
        "same": status == SAME_VERIFIED,
        "differences": differences,
        "missing_fields": missing,
        "a_digest": a.get("digest"),
        "b_digest": b.get("digest"),
    }


def compare_results(a: dict, b: dict) -> dict:
    return compare_conditions(from_result(a), from_result(b))


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Compare two Mango dynamic result files by execution conditions")
    parser.add_argument("a", help="first result.json")
    parser.add_argument("b", help="second result.json")
    args = parser.parse_args(argv)
    first = json.loads(Path(args.a).read_text(encoding="utf-8-sig"))
    second = json.loads(Path(args.b).read_text(encoding="utf-8-sig"))
    outcome = compare_results(first, second)
    print(json.dumps(outcome, ensure_ascii=False, indent=2))
    if outcome["status"] == SAME_VERIFIED:
        return 0
    if outcome["status"] == CONDITIONS_DIFFER:
        return 2
    return 3


if __name__ == "__main__":
    raise SystemExit(main())

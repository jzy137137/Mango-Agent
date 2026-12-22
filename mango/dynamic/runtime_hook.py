"""Configuration-driven byte patches (runtime hooks) for dynamic Study.

A hook file is a small JSON document pinned to an exact binary SHA-256::

    {
      "schema": "mango-runtime-hook/1",
      "name": "tenda-ac18-wps-start-route",
      "target_sha256": "<original httpd sha256>",
      "description": "what the patch changes and why",
      "patches": [
        {"offset": "0x35f8", "expect": "bcc20900", "write": "2ca40900",
         "note": "optional note"}
      ]
    }

The original binary is never modified.  Every patch must provide the exact
bytes expected at that offset, so a version mismatch fails closed instead of
silently patching the wrong instruction.  The hooked copy and metadata are
written under the run directory.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

SCHEMA = "mango-runtime-hook/1"


class HookError(ValueError):
    """A hook was invalid or did not match the target binary."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


def sha256_file(path: str | Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def _offset(value, label: str) -> int:
    if isinstance(value, bool):
        raise HookError(f"{label}: offset must be an integer or hex string")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError as exc:
            raise HookError(f"{label}: invalid offset {value!r}") from exc
    raise HookError(f"{label}: offset must be an integer or hex string")


def _bytes(value, label: str) -> bytes:
    if isinstance(value, list):
        if not value or any(type(x) is not int or not 0 <= x <= 255 for x in value):
            raise HookError(f"{label}: byte list must contain integers 0..255")
        return bytes(value)
    if not isinstance(value, str):
        raise HookError(f"{label}: expected hex string or byte list")
    compact = value.replace(" ", "").replace(":", "").replace("_", "")
    if not compact or len(compact) % 2 or any(c not in "0123456789abcdefABCDEF" for c in compact):
        raise HookError(f"{label}: invalid hex bytes {value!r}")
    return bytes.fromhex(compact)


def _sha(value, label: str) -> str:
    text = str(value or "").strip().lower()
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise HookError(f"{label}: expected a 64-character SHA-256")
    return text


def validate_hook(hook: dict) -> dict:
    """Validate one hook document and return normalized metadata."""
    if not isinstance(hook, dict):
        raise HookError("hook document must be a JSON object")
    if hook.get("schema") not in (None, SCHEMA):
        raise HookError(f"unsupported hook schema: {hook.get('schema')!r}")
    target = _sha(hook.get("target_sha256") or hook.get("original_sha256"),
                  "hook target_sha256")
    patches = hook.get("patches")
    if not isinstance(patches, list) or not patches:
        raise HookError("hook patches must be a non-empty list")
    normalized = []
    for index, patch in enumerate(patches):
        label = f"hook patch[{index}]"
        if not isinstance(patch, dict):
            raise HookError(f"{label}: must be an object")
        offset = _offset(patch.get("offset"), label)
        expect = _bytes(patch.get("expect"), f"{label}.expect")
        write = _bytes(patch.get("write"), f"{label}.write")
        if len(expect) != len(write):
            raise HookError(f"{label}: expect and write must have equal length")
        normalized.append({"offset": offset, "expect": expect, "write": write,
                           "note": str(patch.get("note") or "")})
    return {"schema": SCHEMA,
            "name": str(hook.get("name") or "runtime-hook"),
            "target_sha256": target,
            "description": str(hook.get("description") or ""),
            "patches": normalized}


def load_hook(path: str | Path) -> dict:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise HookError(f"hook file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise HookError(f"invalid hook JSON {path}: {exc}") from exc
    return validate_hook(data)


def apply_hooks(binary: str | Path, hook_paths, out_dir: str | Path) -> dict:
    """Apply one or more hook files to a copy of ``binary``.

    The target SHA is checked against the original binary for every hook.
    Multiple hooks are applied in the order given; every patch still checks
    its expected bytes against the current working copy.
    """
    binary = Path(binary).resolve()
    if not binary.is_file():
        raise HookError(f"binary not found: {binary}")
    if isinstance(hook_paths, (str, Path)):
        hook_paths = [hook_paths]
    hook_paths = list(hook_paths or [])
    if not hook_paths:
        raise HookError("at least one hook file is required")

    original = binary.read_bytes()
    original_sha = sha256_bytes(original)
    data = bytearray(original)
    hooks = []
    for hook_path in hook_paths:
        hook = load_hook(hook_path)
        if hook["target_sha256"] != original_sha:
            raise HookError(
                f"hook target_sha256 does not match binary: {hook['name']} "
                f"expects {hook['target_sha256']}, got {original_sha}")
        applied = []
        for patch in hook["patches"]:
            offset = patch["offset"]
            expect = patch["expect"]
            write = patch["write"]
            if offset < 0 or offset + len(expect) > len(data):
                raise HookError(
                    f"hook {hook['name']}: patch offset {hex(offset)} is outside "
                    f"the {len(data)}-byte binary")
            current = bytes(data[offset:offset + len(expect)])
            if current != expect:
                raise HookError(
                    f"hook {hook['name']}: expected bytes {expect.hex()} at "
                    f"offset {hex(offset)}, found {current.hex()}")
            data[offset:offset + len(write)] = write
            applied.append({"offset": hex(offset), "expect": expect.hex(),
                            "write": write.hex(), "note": patch["note"]})
        hooks.append({"name": hook["name"], "description": hook["description"],
                      "target_sha256": hook["target_sha256"], "patches": applied})

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / (binary.name + ".hooked")
    out_bytes = bytes(data)
    out_path.write_bytes(out_bytes)
    try:
        shutil.copymode(binary, out_path)
    except OSError:
        pass
    metadata = {
        "schema": "mango-runtime-hook-run/1",
        "original_binary": str(binary),
        "original_sha256": original_sha,
        "hooked_binary": str(out_path.resolve()),
        "hooked_sha256": sha256_bytes(out_bytes),
        "hooks": hooks,
    }
    (out_dir / "runtime_hook.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    return metadata


def verify_hook_reachability(folder: str | Path, result: dict, only=None) -> dict:
    """After a hooked dyn run, run gdb reachability for no-crash rows.

    The outcome is attached to dynamic.json under ``hook_verification``.  A
    hook only counts as verified when all selected chains reached the handler
    breakpoint (the caller may include 'source' or other breakpoint roles in
    the reachability report; we only require the handler role).
    """
    folder = Path(folder)
    if not result.get("runtime_hooks"):
        raise ValueError("hook_verification requires a runtime hook")
    verdicts = result.get("verdicts") or {}
    if not any(int(verdicts.get(name) or 0) for name in
               ("dynamic_no_crash", "dynamic_unverified")):
        status = "skipped_no_eligible_rows"
        verification = {"schema": "mango-hook-verification/1", "status": status,
                        "verified": False, "counts": {},
                        "note": "no dynamic_no_crash/dynamic_unverified rows to verify"}
    else:
        from mango.dynamic import dynamic_reachability
        reach = dynamic_reachability.run_for_folder(folder, only=only)
        counts = dict(reach.get("counts") or {})
        checked = int(counts.get("chains_checked") or 0)
        reached = int(counts.get("handler_reached_chains") or 0)
        verified = checked > 0 and reached == checked
        status = "verified" if verified else "handler_not_reached"
        verification = {
            "schema": "mango-hook-verification/1",
            "status": status,
            "verified": verified,
            "counts": counts,
            "reachability_json": str(folder / "reachability.json"),
            "reachability_md": str(folder / "reachability.md"),
        }
    dynamic_path = folder / "dynamic.json"
    dynamic = json.loads(dynamic_path.read_text(encoding="utf-8"))
    dynamic["hook_verification"] = verification
    dynamic_path.write_text(json.dumps(dynamic, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8")
    return verification

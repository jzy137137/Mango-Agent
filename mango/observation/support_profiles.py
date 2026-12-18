"""Support-profile loading and build matching (fwmap service-profile schema).

Profiles are data files under ``data/service-profiles``.  Matching is by
explicit profile name or by the registered ELF SHA-256 of the target binary.
Nothing here changes static analysis or the Agent's normal tool loop.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DIR = ROOT / "data" / "service-profiles"


def _digest(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_profiles(folder=None) -> dict[str, dict]:
    profiles = {}
    directory = Path(folder) if folder else DEFAULT_DIR
    for path in sorted(directory.glob("*.json")):
        try:
            profile = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        name = str(profile.get("name") or path.stem)
        profile["_path"] = str(path)
        profiles[name] = profile
    return profiles


def profile_digest(profile: dict) -> str:
    clean = {key: value for key, value in profile.items()
             if not str(key).startswith("_")}
    raw = json.dumps(clean, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _profile_binary(rootfs, profile, binary=None) -> str:
    if binary and Path(binary).is_file():
        return _digest(binary)
    if rootfs is None:
        return ""
    rel = ((profile.get("firmware") or {}).get("binary")
           or (profile.get("service") or {}).get("binary") or "")
    if not rel:
        return ""
    path = Path(rootfs) / str(rel).lstrip("/")
    return _digest(path) if path.is_file() else ""


def match_profile(rootfs, name: str | None = None, binary: str | None = None,
                  profiles: dict | None = None) -> tuple[dict | None, str]:
    """Return (profile, reason).  Profile identity is always SHA-256 checked."""
    profiles = profiles if profiles is not None else load_profiles()
    if name and name != "auto":
        profile = profiles.get(name)
        if not profile:
            return None, f"没有名为 {name} 的服务档案"
        expected = str((profile.get("firmware") or {}).get("elf_sha256") or "").lower()
        actual = _profile_binary(rootfs, profile, binary)
        if expected and actual != expected:
            return None, "程序摘要与档案不匹配（可能不是同一构建）"
        return profile, ""
    for profile in profiles.values():
        if profile.get("variant"):
            continue
        expected = str((profile.get("firmware") or {}).get("elf_sha256") or "").lower()
        if not expected:
            continue
        if _profile_binary(rootfs, profile, binary) == expected:
            return profile, ""
    return None, "未登记构建：没有匹配的服务档案"

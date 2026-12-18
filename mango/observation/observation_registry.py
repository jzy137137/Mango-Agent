"""Registered dynamic observations and profile selection.

Observation descriptors live under ``data/observations``.  They name the
service profile that knows how to launch the target, and the build SHA-256
they were registered against.  This module only selects registered work; it
does not invent checks or relax the identity requirement.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DIR = ROOT / "data" / "observations"


def load_observations(folder=None) -> list[dict]:
    directory = Path(folder) if folder else DEFAULT_DIR
    out: list[dict] = []
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("profile"):
            data["_path"] = str(path)
            out.append(data)
    return out


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _profile_binary(root: Path, profile: dict) -> Path | None:
    rel = (((profile.get("firmware") or {}).get("binary")
            or (profile.get("service") or {}).get("binary") or ""))
    if not rel:
        return None
    path = root / str(rel).lstrip("/")
    return path if path.is_file() else None


def resolve_targets(rootfs, profiles: dict, *, binary=None,
                    sha256=None, observations: list[dict] | None = None,
                    folder=None) -> list[dict]:
    """Return registered observation groups whose profile + build match.

    The result is ordered by observation file name.  Each item has
    ``profile``, ``sha256`` and ``observations``.  A profile is included only
    when the profile's registered build and the observation's registered
    build both match the target.
    """
    root = Path(rootfs)
    items = observations if observations is not None else load_observations(folder)
    actual_by_binary = str(sha256).lower() if sha256 else None
    if binary:
        binary_path = Path(binary)
        if binary_path.is_file():
            actual_by_binary = _digest(binary_path)
    groups: dict[str, dict] = {}
    for obs in items:
        profile_name = str(obs.get("profile") or "")
        profile = profiles.get(profile_name)
        if not profile:
            continue
        expected_obs = str(obs.get("sha256") or "").lower()
        if not expected_obs:
            continue
        actual = actual_by_binary
        if actual is None:
            profile_binary = _profile_binary(root, profile)
            if profile_binary is None:
                continue
            actual = _digest(profile_binary)
        if actual != expected_obs:
            continue
        expected_profile = str(
            (profile.get("firmware") or {}).get("elf_sha256") or "").lower()
        if expected_profile and expected_profile != actual:
            continue
        group = groups.setdefault(profile_name, {
            "profile": profile_name, "sha256": actual, "observations": [],
        })
        group["observations"].append(obs)
    return list(groups.values())


def resolve_profile(rootfs, profiles: dict, *, binary=None, sha256=None,
                    observations: list[dict] | None = None,
                    folder=None) -> str | None:
    """Choose one profile for ``--profile auto`` when observation evidence is unambiguous."""
    targets = resolve_targets(
        rootfs, profiles, binary=binary, sha256=sha256,
        observations=observations, folder=folder)
    if len(targets) != 1:
        return None
    return str(targets[0]["profile"])

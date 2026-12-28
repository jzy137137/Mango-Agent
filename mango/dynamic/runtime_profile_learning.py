"""Learn runtime_profiles automatically from a successful manual probe.

Input: a failed initial adapter and the human/agent-fixed accepted adapter.
Output: portable JSON profile with layout signature, added/removed steps,
required-step descriptions, host_assets and the solved action template.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from copy import deepcopy
from pathlib import Path

STORE = Path(__file__).with_name("runtime_profiles_learned.json")


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def _all_steps(adapter: dict) -> list[dict]:
    return [s for a in (adapter.get("actions") or [])
            for s in (a.get("steps") or [])]


def _feature_for_step(step: dict):
    kind = step.get("kind")
    args = step.get("args") or {}
    if kind in ("copy_tree", "copy_file"):
        return args.get("src")
    if kind == "start_process":
        argv = args.get("argv") or []
        return argv[0] if argv else None
    if kind == "copy_host_file":
        return args.get("dst")
    if kind == "wait_path":
        return args.get("path")
    return None


def _rel_if_exists(root: Path, value) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    rel = value.lstrip("/")
    p = root / rel
    if p.exists() or p.is_symlink():
        return rel
    return None


def _describe(step: dict) -> str:
    kind = step.get("kind")
    args = step.get("args") or {}
    if kind == "copy_tree":
        return f"copy_tree {args.get('src')} -> {args.get('dst')}"
    if kind == "copy_host_file":
        return f"copy_host_file {args.get('src')} -> {args.get('dst')}"
    if kind == "start_process":
        return "start_process " + " ".join(args.get("argv") or [])
    if kind == "wait_port":
        return f"wait_port host={args.get('host', '127.0.0.1')} port={args.get('port')}"
    if kind == "wait_path":
        return f"wait_path {args.get('path')}"
    if kind in ("http_request", "chroot_exec", "copy_file", "write_text", "mkdir"):
        return json.dumps({"kind": kind, "args": args}, ensure_ascii=False)[:500]
    return json.dumps(step, ensure_ascii=False)[:500]


def learn_runtime_profile(before_adapter: dict, solved_adapter: dict, rootfs, *,
                          profile_id: str | None = None,
                          match_threshold: float = 0.8) -> dict:
    root = Path(rootfs)
    before = _all_steps(before_adapter)
    solved = _all_steps(solved_adapter)
    before_keys = {_canon(s) for s in before}
    solved_keys = {_canon(s) for s in solved}
    added = [s for s in solved if _canon(s) not in before_keys]
    removed = [s for s in before if _canon(s) not in solved_keys]

    signature = set()
    for step in added:
        rel = _rel_if_exists(root, _feature_for_step(step))
        if rel:
            signature.add(rel)
    signature = sorted(signature)
    if not signature:
        raise ValueError("cannot derive a layout signature from the adapter diff")

    host_assets = []
    for step in added:
        if step.get("kind") == "copy_host_file":
            args = step.get("args") or {}
            host_assets.append({"src": args.get("src"), "dst": args.get("dst")})

    if profile_id is None:
        digest = hashlib.sha1("\n".join(signature).encode()).hexdigest()[:10]
        profile_id = "learned-" + digest
    return {
        "id": profile_id,
        "source": "learned_from_solved_adapter",
        "signature": signature,
        "match_threshold": match_threshold,
        "required_steps": [_describe(s) for s in added],
        "host_assets": host_assets,
        "added_steps": deepcopy(added),
        "removed_steps": deepcopy(removed),
        "template_actions": deepcopy(solved_adapter.get("actions") or []),
        "solved_adapter_name": solved_adapter.get("name"),
        "notes": [
            "Learned by diffing a failed adapter against a successful probe.",
            "signature paths must match at >= match_threshold for reuse.",
        ],
    }


def profile_matches(profile: dict, rootfs) -> bool:
    root = Path(rootfs)
    for rel in profile.get("required_files") or []:
        if not (root / rel).exists():
            return False
    sig = profile.get("signature") or []
    if not sig:
        return False
    present = sum(1 for rel in sig
                  if (root / rel).exists() or (root / rel).is_symlink())
    return present / len(sig) >= float(profile.get("match_threshold", 0.8))


def load_learned_profiles(store=STORE) -> list[dict]:
    p = Path(store)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else (data.get("profiles") or [])


def save_learned_profile(profile: dict, store=STORE) -> Path:
    p = Path(store)
    profiles = load_learned_profiles(p)
    profiles = [x for x in profiles if x.get("id") != profile.get("id")]
    profiles.append(profile)
    p.write_text(json.dumps(profiles, ensure_ascii=False, indent=2) + "\n",
                 encoding="utf-8")
    return p


def matching_learned_profiles(rootfs, store=STORE) -> list[dict]:
    return [p for p in load_learned_profiles(store) if profile_matches(p, rootfs)]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--before", required=True)
    parser.add_argument("--solved", required=True)
    parser.add_argument("--result", default="")
    parser.add_argument("--store", default=str(STORE))
    args = parser.parse_args(argv)
    before = json.loads(Path(args.before).read_text(encoding="utf-8"))
    solved = json.loads(Path(args.solved).read_text(encoding="utf-8"))
    profile = learn_runtime_profile(before, solved, args.rootfs)
    save_learned_profile(profile, args.store)
    text = json.dumps(profile, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

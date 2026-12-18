"""Rootfs preparation for support profiles.

Profiles can declare directories to create, files to copy, executable bits to
set, and log files to reset before starting the target service.  Paths are
resolved as if the rootfs were the chroot root, so an absolute symlink such as
``/var -> /tmp/var`` never escapes to the host filesystem.
"""
from __future__ import annotations

import os
import shutil
from collections import deque
from pathlib import Path

MAX_SYMLINKS = 40


def _root(rootfs) -> Path:
    root = Path(rootfs).resolve()
    if not root.is_dir():
        raise ValueError(f"rootfs 不存在：{rootfs}")
    return root


def _pending(rel) -> deque:
    return deque(str(rel).replace("\\", "/").split("/"))


def _display(root: Path, path: Path) -> str:
    try:
        return "/" + path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def resolve_path(rootfs, rel, *, follow_last: bool = True) -> Path:
    """Resolve one in-rootfs path without allowing symlinks to escape."""
    root = _root(rootfs)
    pending = _pending(rel)
    parts: list[str] = []
    links = 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise ValueError(f"路径越出 rootfs：{rel}")
            parts.pop()
            continue
        candidate = root.joinpath(*parts, part)
        remaining = any(item not in ("", ".") for item in pending)
        if os.path.islink(candidate) and (follow_last or remaining):
            links += 1
            if links > MAX_SYMLINKS:
                raise ValueError(f"符号链接层级过深：{rel}")
            target = os.readlink(candidate).replace("\\", "/")
            if target.startswith("/"):
                parts = []
            pending = deque(target.split("/")) + pending
            continue
        parts.append(part)
    return root.joinpath(*parts)


def ensure_dir(rootfs, rel, *, changes: list | None = None,
               source: str = "prep.dirs") -> Path:
    """Create a directory tree inside rootfs, following in-rootfs symlinks."""
    root = _root(rootfs)
    pending = _pending(rel)
    parts: list[str] = []
    links = 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise ValueError(f"路径越出 rootfs：{rel}")
            parts.pop()
            continue
        current = root.joinpath(*parts, part)
        if os.path.islink(current):
            links += 1
            if links > MAX_SYMLINKS:
                raise ValueError(f"符号链接层级过深：{rel}")
            target = os.readlink(current).replace("\\", "/")
            if target.startswith("/"):
                parts = []
            pending = deque(target.split("/")) + pending
            continue
        if current.is_dir():
            parts.append(part)
            continue
        existed = current.exists()
        if existed:
            current.unlink()
        current.mkdir()
        parts.append(part)
        if changes is not None:
            changes.append({
                "path": _display(root, current),
                "action": "mkdir", "replaced_file": bool(existed),
                "source": source,
            })
    return root.joinpath(*parts)


def _virtual_parent(rel) -> str:
    text = str(rel).replace("\\", "/").rstrip("/")
    if "/" not in text:
        return ""
    return text.rsplit("/", 1)[0]


def prepare(rootfs, profile: dict) -> list[dict]:
    """Apply ``profile["prep"]`` and return human-readable changes/errors."""
    root = _root(rootfs)
    prep = profile.get("prep") or {}
    changes: list[dict] = []

    for rel in prep.get("dirs") or []:
        if not rel:
            continue
        try:
            ensure_dir(root, rel, changes=changes, source="prep.dirs")
        except (OSError, ValueError) as exc:
            changes.append({"path": str(rel), "action": "error",
                            "source": "prep.dirs", "error": str(exc)})

    for item in prep.get("copy") or []:
        if not isinstance(item, dict) or not item.get("from") or not item.get("to"):
            changes.append({"path": "", "action": "error", "source": "prep.copy",
                            "error": "copy 需要 from 和 to"})
            continue
        try:
            src = resolve_path(root, item["from"])
            if not src.is_file():
                raise ValueError(f"源文件不存在：{item['from']}")
            parent = _virtual_parent(item["to"])
            if parent:
                ensure_dir(root, parent, changes=changes, source="prep.copy")
            dst = resolve_path(root, item["to"])
            if dst.is_dir():
                raise ValueError(f"目标路径是目录：{item['to']}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            os.chmod(dst, int(str(item.get("mode") or "0644"), 8))
            changes.append({"path": "/" + str(item["to"]).lstrip("/"),
                            "action": "copy", "source": "prep.copy"})
        except (OSError, ValueError) as exc:
            changes.append({"path": str(item.get("to") or ""), "action": "error",
                            "source": "prep.copy", "error": str(exc)})

    for rel in prep.get("chmod") or []:
        if not rel:
            continue
        try:
            path = resolve_path(root, rel)
            if not path.exists():
                continue
            if path.is_dir():
                for base, _dirs, files in os.walk(path):
                    for name in files:
                        os.chmod(os.path.join(base, name), 0o755)
            else:
                os.chmod(path, 0o755)
            changes.append({"path": str(rel), "action": "chmod",
                            "mode": "0755", "source": "prep.chmod"})
        except (OSError, ValueError) as exc:
            changes.append({"path": str(rel), "action": "error",
                            "source": "prep.chmod", "error": str(exc)})
    return changes


def reset_collection(rootfs, collect_cfg: dict | None) -> dict:
    """Prepare log sources: parent dirs, empty files, and stale sockets."""
    root = _root(rootfs)
    collect_cfg = collect_cfg or {}
    result: dict = {"created": [], "removed": [], "errors": []}

    for rel in collect_cfg.get("files") or []:
        if not rel:
            continue
        try:
            parent = _virtual_parent(rel)
            if parent:
                ensure_dir(root, parent, source="collect.files")
        except (OSError, ValueError) as exc:
            result["errors"].append(f"{rel}: {exc}")

    for rel in collect_cfg.get("create") or []:
        if not rel:
            continue
        try:
            parent = _virtual_parent(rel)
            if parent:
                ensure_dir(root, parent, source="collect.create")
            path = resolve_path(root, rel)
            if path.exists() and not path.is_file():
                raise ValueError("日志路径不是普通文件")
            before = path.stat().st_size if path.is_file() else 0
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"")
            result["created"].append({"path": str(rel), "from_bytes": before})
        except (OSError, ValueError) as exc:
            result["errors"].append(f"{rel}: {exc}")

    for rel in collect_cfg.get("remove") or []:
        if not rel:
            continue
        try:
            path = resolve_path(root, rel, follow_last=False)
            if path.is_dir():
                raise ValueError("需要删除的路径是目录")
            if os.path.lexists(path):
                path.unlink()
                result["removed"].append(str(rel))
        except (OSError, ValueError) as exc:
            result["errors"].append(f"{rel}: {exc}")
    return result

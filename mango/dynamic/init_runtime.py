"""Firmwell-style runtime observation for Linux firmware rootfs trees.

The module has three deliberately separate layers:

* ``discover_init_plan`` reads inittab/rc scripts and proposes a small boot
  chain.  It does not execute anything.
* ``scan_process_tree`` observes the live processes whose ``/proc/<pid>/root``
  points at the target rootfs, together with their listeners and service
  identity.  It is read-only.
* ``InitRuntimeRunner`` executes the proposed boot chain as ordinary child
  processes, takes a runtime snapshot after each step, and leaves the evidence
  for the repair loop.  It is not a vulnerability oracle.

The runner intentionally reuses ``AdapterExecutor`` for chroot/qemu process
startup instead of introducing a second launch path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

SCHEMA = "mango-init-runtime/1"
PLAN_SCHEMA = "mango-init-plan/1"
SNAPSHOT_SCHEMA = "mango-runtime-snapshot/1"

INITTAB_ACTIONS = {
    "sysinit", "wait", "once", "respawn", "respawnlate", "askfirst",
    "ctrlaltdel", "shutdown", "restart", "boot", "bootwait", "initdefault",
    "powerwait", "off", "ondemand", "powerfail",
}
SHELL_META = set("|&;<>()$`*?[]{}~\n")
NET_TABLES = (("tcp", "tcp"), ("tcp6", "tcp"),
              ("udp", "udp"), ("udp6", "udp"))


def _rel(path: str) -> str:
    return str(path).replace("\\", "/").lstrip("/")


def _host_path(root: Path, rel: str) -> Path:
    return root / _rel(rel)


def _exists(root: Path, rel: str) -> bool:
    path = _host_path(root, rel)
    return path.is_file() or path.is_symlink()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_inittab(text: str) -> list[dict]:
    """Parse inittab entries, preserving commands that contain colons."""
    entries = []
    for lineno, raw in enumerate(str(text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        action_index = None
        for index in range(2, len(fields)):
            if fields[index].strip() in INITTAB_ACTIONS:
                action_index = index
                break
        if action_index is None:
            continue
        command = ":".join(fields[action_index + 1:]).strip()
        if not command:
            continue
        entries.append({
            "id": fields[0].strip(),
            "runlevels": ":".join(fields[1:action_index]).strip(),
            "action": fields[action_index].strip(),
            "command": command,
            "line": lineno,
        })
    return entries


def _first_line(path: Path) -> bytes:
    try:
        data = path.read_bytes()[:4096]
    except OSError:
        return b""
    return data.split(b"\n", 1)[0].rstrip(b"\r")


def script_argv(rootfs, rel: str, *args) -> list[str]:
    """Return the argv QEMU should run for an init script.

    Shebang lines can carry an extra argument (OpenWrt uses
    ``#!/bin/sh /etc/rc.common``).  That argument must be reproduced when
    qemu-user executes the target interpreter directly.
    """
    root = Path(rootfs)
    path = _host_path(root, rel)
    if not (path.is_file() or path.is_symlink()):
        raise FileNotFoundError(f"script does not exist in rootfs: {rel}")
    absolute = "/" + _rel(rel)
    line = _first_line(path)
    suffix = [str(item) for item in args]
    if line.startswith(b"#!"):
        try:
            parts = shlex.split(line[2:].decode("utf-8", "replace").strip())
        except ValueError:
            parts = []
        if parts:
            return [parts[0], *parts[1:], absolute, *suffix]
    try:
        magic = path.read_bytes()[:4]
    except OSError:
        magic = b""
    if magic == b"\x7fELF":
        return [absolute, *suffix]
    return ["/bin/sh", absolute, *suffix]


def _simple_script_step(root: Path, command: str) -> tuple | None:
    """Return (argv, script_rel) for a simple path command, or None/False.

    None means "let /bin/sh parse the command".  False means the command
    clearly names a missing absolute/relative path and should be skipped.
    """
    if any(char in SHELL_META for char in command) or "=" in command.split(None, 1)[0]:
        return None
    try:
        tokens = shlex.split(command)
    except ValueError:
        return None
    if not tokens:
        return None
    first = tokens[0]
    if not ("/" in first):
        return None
    if first.startswith("/"):
        rel = _rel(first)
    elif first.startswith("./"):
        rel = first[2:]
    else:
        rel = first
    if not _exists(root, rel):
        return False
    try:
        return script_argv(root, rel, *tokens[1:]), rel
    except OSError:
        return False


def _shell_available(root: Path) -> bool:
    return _exists(root, "bin/sh") or _exists(root, "usr/bin/sh")


def _rc_d_entries(root: Path) -> list[str]:
    rc_dir = root / "etc" / "rc.d"
    if not rc_dir.is_dir():
        return []
    out = []
    try:
        for entry in sorted(rc_dir.iterdir(), key=lambda item: item.name):
            if (entry.name.startswith("S") and any(ch.isdigit() for ch in entry.name)
                    and (entry.is_file() or entry.is_symlink())):
                out.append("etc/rc.d/" + entry.name)
    except OSError:
        return []
    return out


def discover_init_plan(rootfs, *, max_commands: int = 16) -> dict:
    """Pick a bounded order of inittab/rc/init entrypoints from the rootfs."""
    root = Path(rootfs)
    plan = {
        "schema": PLAN_SCHEMA,
        "rootfs": str(root),
        "mode": "none",
        "steps": [],
        "warnings": [],
        "source": None,
    }
    if not root.is_dir():
        plan["warnings"].append("rootfs directory does not exist")
        return plan

    inittab = root / "etc" / "inittab"
    sysinit = []
    if inittab.is_file():
        try:
            entries = parse_inittab(inittab.read_text(
                encoding="utf-8", errors="replace"))
        except OSError as exc:
            entries = []
            plan["warnings"].append(f"cannot read etc/inittab: {exc}")
        sysinit = [entry for entry in entries if entry["action"] == "sysinit"]
        if sysinit:
            plan["source"] = "inittab:sysinit"
            for entry in sysinit:
                if len(plan["steps"]) >= max_commands:
                    plan["warnings"].append(
                        f"inittab sysinit truncated at {max_commands} commands")
                    break
                command = entry["command"]
                simple = _simple_script_step(root, command)
                if simple is False:
                    plan["warnings"].append(
                        f"inittab sysinit target missing: {command}")
                    continue
                if simple is not None:
                    argv, script = simple
                else:
                    if not _shell_available(root):
                        plan["warnings"].append(
                            f"no /bin/sh for inittab sysinit: {command}")
                        continue
                    argv, script = ["/bin/sh", "-c", command], None
                plan["steps"].append({
                    "kind": "init_command",
                    "source": "inittab:sysinit",
                    "entry": entry["id"], "action": entry["action"],
                    "command": command, "argv": argv,
                    **({"script": script} if script else {}),
                })
            if plan["steps"]:
                plan["mode"] = "inittab"
                return plan

    for rel in ("etc/rcS", "etc/init.d/rcS", "etc/rc.d/rcS",
                "etc_ro/rcS", "etc/rc.sh"):
        if not _exists(root, rel):
            continue
        try:
            argv = script_argv(root, rel)
        except OSError as exc:
            plan["warnings"].append(f"cannot read {rel}: {exc}")
            continue
        plan["mode"] = "rcS"
        plan["source"] = rel
        plan["steps"].append({
            "kind": "init_command", "source": "rcS", "script": rel,
            "argv": argv,
        })
        return plan

    rc_entries = _rc_d_entries(root)
    procd = _exists(root, "sbin/procd")
    if rc_entries:
        if procd:
            plan["steps"].append({
                "kind": "init_daemon", "source": "primary-init",
                "argv": ["/sbin/procd"],
                "reason": "OpenWrt-style procd before rc.d scripts",
            })
            if _exists(root, "sbin/ubusd"):
                plan["steps"].append({
                    "kind": "init_daemon", "source": "ubusd",
                    "argv": ["/sbin/ubusd"],
                    "reason": "OpenWrt ubus daemon required by rpcd/nginx/gl-ngx-session",
                })
            plan["source"] = "procd+etc/rc.d"
        for rel in rc_entries:
            if len(plan["steps"]) >= max_commands:
                plan["warnings"].append(
                    f"etc/rc.d scripts truncated at {max_commands} commands")
                break
            try:
                argv = script_argv(root, rel, "boot")
            except OSError as exc:
                plan["warnings"].append(f"cannot read {rel}: {exc}")
                continue
            plan["steps"].append({
                "kind": "init_command", "source": "rc.d",
                "script": rel, "argv": argv,
            })
        if plan["steps"]:
            plan["mode"] = "procd-rc.d" if procd else "rc.d"
            plan["source"] = plan["source"] or "etc/rc.d"
            return plan

    for rel in ("sbin/procd", "sbin/init", "linuxrc", "sbin/rc"):
        if not _exists(root, rel):
            continue
        plan["mode"] = "primary-init"
        plan["source"] = rel
        plan["steps"].append({
            "kind": "init_daemon", "source": "primary-init",
            "argv": ["/" + rel], "reason": "no shell init script found",
        })
        return plan

    plan["warnings"].append("no init entrypoint was discovered")
    return plan


def _parse_proc_stat(text: str) -> dict | None:
    text = str(text or "")
    left = text.find("(")
    right = text.rfind(")")
    if left < 0 or right <= left:
        return None
    try:
        pid = int(text[:left].strip())
    except ValueError:
        return None
    comm = text[left + 1:right]
    fields = text[right + 2:].split()
    if len(fields) < 2:
        return None

    def as_int(index):
        try:
            return int(fields[index])
        except (IndexError, ValueError):
            return None

    return {
        "pid": pid,
        "comm": comm,
        "state": fields[0],
        "ppid": as_int(1),
        "pgrp": as_int(2),
        "session": as_int(3),
        "num_threads": as_int(17),
        "start_ticks": as_int(19),
        "vsize": as_int(20),
        "rss": as_int(21),
    }


def _read_text(path: Path, limit: int = 4096) -> str:
    try:
        return path.read_bytes()[:limit].decode("utf-8", "replace").strip()
    except OSError:
        return ""


def _read_cmdline(path: Path) -> list[str]:
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    parts = [part.decode("utf-8", "replace")
             for part in raw.split(b"\x00") if part]
    return parts


def target_argv(cmdline: list[str]) -> list[str]:
    """Strip a qemu-static/binfmt launcher from /proc/<pid>/cmdline."""
    if not cmdline:
        return []
    first = os.path.basename(cmdline[0])
    lower = first.lower()
    qemu_static = lower.startswith("qemu-") and lower.endswith("-static")
    binfmt = ("binfmt" in lower
              or "/qemu-binfmt/" in cmdline[0].replace("\\", "/"))
    if not qemu_static and not binfmt:
        return list(cmdline)
    start = 1
    if qemu_static:
        while start < len(cmdline) and cmdline[start].startswith("-"):
            start += 1
    if start >= len(cmdline):
        return []
    # binfmt_misc with the P flag prepends the original argv[0]; qemu then
    # sees the target path twice.  Drop the duplicate so the identity is the
    # firmware binary, not the qemu wrapper.
    if binfmt and start + 1 < len(cmdline) and cmdline[start] == cmdline[start + 1]:
        start += 1
    return cmdline[start:]


def _decode_addr(addr_hex: str, ipv6: bool) -> tuple[str, int]:
    host_hex, port_hex = addr_hex.rsplit(":", 1)
    port = int(port_hex, 16)
    raw = bytes.fromhex(host_hex)
    if ipv6:
        if len(raw) != 16:
            return host_hex, port
        raw = b"".join(raw[index:index + 4][::-1]
                       for index in range(0, 16, 4))
        return socket.inet_ntop(socket.AF_INET6, raw), port
    if len(raw) != 4:
        return host_hex, port
    raw = raw[::-1]
    return socket.inet_ntoa(raw), port


def _listener_rows(proc_root: Path, inode_pids: dict,
                   process_by_pid: dict | None = None) -> list[dict]:
    process_by_pid = process_by_pid or {}
    listeners = []
    net_dir = proc_root / "net"
    for table, protocol in NET_TABLES:
        path = net_dir / table
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 10:
                continue
            local, state, inode = fields[1], fields[3].upper(), fields[9]
            if protocol == "tcp" and state != "0A":
                continue
            if protocol == "udp" and state not in ("07", "0A"):
                continue
            owner_pids = sorted(int(pid) for pid in inode_pids.get(inode, []))
            if not owner_pids:
                continue
            try:
                address, port = _decode_addr(local, table.endswith("6"))
            except (ValueError, OSError):
                address, port = local, 0
            owners = []
            for pid in owner_pids:
                item = process_by_pid.get(pid) or {}
                owners.append({
                    "pid": pid,
                    "ppid": item.get("ppid"),
                    "state": item.get("state"),
                    "start_time": item.get("start_time"),
                    "cmdline": item.get("cmdline") or [],
                    "target_binary": item.get("target_binary") or "",
                    "binary_sha256": item.get("binary_sha256") or "",
                })
            listeners.append({
                "protocol": protocol,
                "address": address,
                "port": port,
                "state": state,
                "inode": inode,
                "owner_pids": owner_pids,
                "owners": owners,
            })
    listeners.sort(key=lambda item: (item["port"], item["protocol"],
                                     item["address"], item["inode"]))
    return listeners


def _boot_time(proc_root: Path):
    try:
        lines = (proc_root / "stat").read_text(
            encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        if line.startswith("btime "):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def _unescape_mountinfo(value: str) -> str:
    return re.sub(r"\\([0-7]{3})",
                  lambda match: chr(int(match.group(1), 8)), value)


def _parse_mountinfo(text: str) -> list[dict]:
    mounts = []
    for line in str(text or "").splitlines():
        fields = line.split()
        if len(fields) < 10 or "-" not in fields:
            continue
        separator = fields.index("-")
        if separator + 1 >= len(fields):
            continue
        mountpoint = _unescape_mountinfo(fields[4])
        mounts.append({
            "mountpoint": mountpoint,
            "fstype": fields[separator + 1],
            "source": fields[separator + 2] if len(fields) > separator + 2 else "",
        })
    return mounts


def mounts_under(rootfs, *, mountinfo_path="/proc/self/mountinfo") -> list[dict]:
    """Return mounts whose mountpoint is strictly inside this rootfs."""
    try:
        text = Path(mountinfo_path).read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return []
    root = os.path.realpath(str(rootfs))
    prefix = root.rstrip(os.sep) + os.sep
    result = []
    for mount in _parse_mountinfo(text):
        target = os.path.realpath(mount["mountpoint"])
        if target.startswith(prefix):
            result.append({**mount, "mountpoint": target})
    result.sort(key=lambda item: item["mountpoint"])
    return result


def release_new_mounts(rootfs, before_paths, *, log=print) -> list[dict]:
    """Unmount mounts that appeared during an init attempt, deepest first."""
    before = {os.path.realpath(str(path)) for path in before_paths or []}
    current = mounts_under(rootfs)
    new = [item for item in current
           if item["mountpoint"] not in before]
    new.sort(key=lambda item: len(Path(item["mountpoint"]).parts),
             reverse=True)
    released = []
    for item in new:
        path = item["mountpoint"]
        entry = {"mountpoint": path, "fstype": item["fstype"]}
        try:
            completed = subprocess.run(
                ["umount", "-l", path], capture_output=True, text=True,
                timeout=15, check=False)
            entry["released"] = completed.returncode == 0
            if completed.returncode != 0:
                entry["error"] = (completed.stderr or "").strip()[:300]
        except (OSError, subprocess.SubprocessError) as exc:
            entry["released"] = False
            entry["error"] = f"{type(exc).__name__}: {exc}"
        released.append(entry)
        if entry.get("released"):
            log(f"[init-runtime] released mount {path} ({item['fstype']})")
        else:
            log(f"[init-runtime] could not release mount {path}: "
                f"{entry.get('error')}")
    return released


def _start_epoch(boot_time, ticks, hz):
    if boot_time is None or ticks is None or not hz:
        return None
    return round(boot_time + ticks / float(hz), 3)


def _binary_identity(root: Path, argv: list[str], cache: dict):
    if not argv:
        return "", "", ""
    target = str(argv[0])
    # chroot/binfmt launchers may invoke a relative argv[0] such as
    # "usr/sbin/httpd"; the process root is the firmware root, so normalize it
    # before resolving the binary identity.
    if not target.startswith("/"):
        target = posixpath.normpath("/" + target)
    result = cache.get(target)
    if result is not None:
        return result
    path = ""
    digest = ""
    try:
        from mango.dynamic.adapter_executor import resolve_in_rootfs
        resolved = resolve_in_rootfs(root, target)
        if resolved.is_file():
            path = "/" + resolved.relative_to(root.resolve()).as_posix()
            digest = _sha256_file(resolved)
    except Exception:                                  # noqa: BLE001
        pass
    result = (target, path, digest)
    cache[target] = result
    return result


def scan_process_tree(rootfs, *, proc_root="/proc", match_root: bool = True,
                      include_files: bool = True, max_processes: int = 200,
                      max_open_files: int = 64) -> dict:
    """Observe processes and listeners belonging to one rootfs.

    Process association uses ``/proc/<pid>/root`` so a qemu process cannot be
    attributed to another firmware by name alone.  Listener ownership is built
    from socket inodes found in the processes' file descriptors.
    """
    root = Path(rootfs)
    proc = Path(proc_root)
    snapshot = {
        "schema": SNAPSHOT_SCHEMA,
        "rootfs": str(root),
        "supported": proc.is_dir(),
        "processes": [],
        "listeners": [],
        "mounts": [],
        "children": {},
        "blockers": [],
        "summary": {},
        "truncated": False,
    }
    if not snapshot["supported"]:
        snapshot["summary"] = {"process_count": 0, "listener_count": 0,
                               "mount_count": 0}
        return snapshot

    root_target = os.path.realpath(str(root))
    proc_targets = [item for item in proc.iterdir() if item.name.isdigit()]
    proc_targets.sort(key=lambda item: int(item.name))
    hz = None
    if hasattr(os, "sysconf") and os.name == "posix":
        try:
            hz = os.sysconf("SC_CLK_TCK")
        except (ValueError, OSError):
            hz = None
    boot_time = _boot_time(proc)
    binary_cache = {}
    inode_pids: dict[str, list[int]] = {}
    process_by_pid = {}

    for entry in proc_targets:
        if len(snapshot["processes"]) >= max_processes:
            snapshot["truncated"] = True
            break
        pid = int(entry.name)
        if match_root:
            try:
                target_root = os.path.realpath(
                    os.readlink(str(entry / "root")))
            except OSError:
                continue
            if target_root != root_target:
                continue
        stat = _parse_proc_stat(_read_text(entry / "stat"))
        if not stat:
            continue
        cmdline = _read_cmdline(entry / "cmdline")
        target = target_argv(cmdline)
        binary, binary_path, binary_sha = _binary_identity(
            root, target, binary_cache)
        open_files = []
        inodes = []
        if include_files:
            fd_dir = entry / "fd"
            try:
                fds = sorted(fd_dir.iterdir(), key=lambda item: item.name)
            except OSError:
                fds = []
            for fd in fds:
                if len(open_files) >= max_open_files:
                    break
                try:
                    link = os.readlink(str(fd))
                except OSError:
                    continue
                open_files.append(link)
                if link.startswith("socket:[") and link.endswith("]"):
                    inode = link[len("socket:["):-1]
                    inodes.append(inode)
                    inode_pids.setdefault(inode, [])
                    if pid not in inode_pids[inode]:
                        inode_pids[inode].append(pid)
        start_time = _start_epoch(boot_time, stat.get("start_ticks"), hz)
        process = {
            "pid": pid,
            "ppid": stat.get("ppid"),
            "pgid": stat.get("pgrp"),
            "session": stat.get("session"),
            "state": stat.get("state"),
            "name": stat.get("comm") or "",
            "cmdline": cmdline,
            "target_argv": target,
            "target_binary": binary,
            "binary_path": binary_path,
            "binary_sha256": binary_sha,
            "start_time": start_time,
            "start_ticks": stat.get("start_ticks"),
            "threads": stat.get("num_threads"),
            "wchan": _read_text(entry / "wchan"),
            "open_files": open_files,
            "socket_inodes": inodes,
        }
        snapshot["processes"].append(process)
        process_by_pid[pid] = process

    children: dict[str, list[int]] = {}
    for process in snapshot["processes"]:
        parent = process.get("ppid")
        if parent is None:
            continue
        children.setdefault(str(parent), []).append(process["pid"])
    snapshot["children"] = children
    snapshot["listeners"] = _listener_rows(
        proc, inode_pids, process_by_pid)
    snapshot["mounts"] = mounts_under(root)

    blockers = []
    for process in snapshot["processes"]:
        state = process.get("state")
        if state not in ("Z", "D", "T", "t"):
            continue
        kind = {"Z": "unreaped_zombie", "D": "io_wait",
                "T": "stopped", "t": "stopped"}[state]
        blockers.append({
            "kind": kind,
            "resource": f"pid:{process['pid']}",
            "evidence": (
                f"{process.get('name') or '?'} state={state} "
                f"ppid={process.get('ppid')} wchan={process.get('wchan') or '?'}"),
            "pid": process["pid"],
        })
    snapshot["blockers"] = blockers
    snapshot["summary"] = {
        "process_count": len(snapshot["processes"]),
        "listener_count": len(snapshot["listeners"]),
        "zombie_count": sum(1 for item in snapshot["processes"]
                            if item.get("state") == "Z"),
        "blocker_count": len(blockers),
        "mount_count": len(snapshot["mounts"]),
    }
    return snapshot


def _snapshot_diff(before: dict, after: dict) -> tuple[list[int], list[dict]]:
    old_pids = {item['pid'] for item in before.get("processes") or []}
    new_pids = sorted(item["pid"] for item in after.get("processes") or []
                      if item["pid"] not in old_pids)
    old_keys = {
        (item.get("protocol"), item.get("address"), item.get("port"),
         item.get("inode"))
        for item in before.get("listeners") or []
    }
    new_listeners = [
        item for item in after.get("listeners") or []
        if (item.get("protocol"), item.get("address"), item.get("port"),
            item.get("inode")) not in old_keys
    ]
    return new_pids, new_listeners


WAIT_SCHEMA = "mango-init-wait/1"
IDENTITY_SCHEMA = "mango-service-identity/1"


def _listener_key(listener: dict) -> tuple:
    return (listener.get("protocol"), listener.get("address"),
            listener.get("port"), listener.get("inode"))


def _matching_listeners(snapshot: dict, condition: dict,
                        baseline: dict | None = None) -> list[dict]:
    try:
        port = int(condition.get("port") or 0)
    except (TypeError, ValueError):
        return []
    host = str(condition.get("host") or "")
    protocols = condition.get("protocols")
    expected_binaries = {
        str(item) for item in (condition.get("expected_binaries") or [])
        if item
    }
    expected_sha = {
        str(item).lower()
        for item in (condition.get("expected_binary_sha256") or [])
        if item
    }
    baseline_keys = {
        _listener_key(item) for item in
        ((baseline or {}).get("listeners") or [])
    }
    matches = []
    for listener in snapshot.get("listeners") or []:
        try:
            if int(listener.get("port") or 0) != port:
                continue
        except (TypeError, ValueError):
            continue
        if protocols and listener.get("protocol") not in protocols:
            continue
        if condition.get("fresh_listener") and \
                _listener_key(listener) in baseline_keys:
            continue
        if expected_binaries or expected_sha:
            owner_match = False
            for owner in listener.get("owners") or []:
                if expected_binaries and \
                        owner.get("target_binary") not in expected_binaries:
                    continue
                if expected_sha and str(owner.get("binary_sha256") or "").lower() \
                        not in expected_sha:
                    continue
                owner_match = True
                break
            if not owner_match:
                continue
        address = str(listener.get("address") or "")
        if host and address not in ("0.0.0.0", "::", "*") and \
                address != host and not (
                    host in ("127.0.0.1", "localhost", "::1")
                    and address in ("127.0.0.1", "::1")):
            continue
        matches.append(listener)
    return matches


def _condition_satisfied(root: Path, snapshot: dict, condition: dict,
                         baseline: dict | None = None) -> bool:
    kind = condition.get("kind")
    if kind == "path":
        path = str(condition.get("path") or "")
        if not path:
            return False
        target = _host_path(root, path)
        return target.exists() or target.is_symlink()
    if kind != "port":
        return False
    return bool(_matching_listeners(snapshot, condition, baseline))


def _expected_binary_identity(root: Path, paths) -> tuple[list[str], list[str]]:
    from mango.dynamic.adapter_executor import resolve_in_rootfs

    resolved_paths = set()
    hashes = set()
    for path in paths or []:
        if not path:
            continue
        try:
            target = resolve_in_rootfs(root, str(path))
        except Exception:                              # noqa: BLE001
            continue
        if not target.is_file():
            continue
        try:
            resolved_paths.add(
                "/" + target.relative_to(root.resolve()).as_posix())
            hashes.add(_sha256_file(target))
        except (OSError, ValueError):
            continue
    return sorted(resolved_paths), sorted(hashes)


def prepare_wait_conditions(rootfs, conditions) -> list[dict]:
    """Enrich port conditions with fresh-listener and binary identity."""
    root = Path(rootfs)
    out = []
    for condition in conditions or []:
        if not isinstance(condition, dict):
            continue
        item = dict(condition)
        if item.get("kind") == "port":
            if "fresh_listener" not in item:
                item["fresh_listener"] = True
            paths = [str(path) for path in
                     (item.get("expected_binaries") or []) if path]
            resolved, hashes = _expected_binary_identity(root, paths)
            if resolved:
                item["expected_binaries"] = sorted(set(paths + resolved))
            if hashes:
                item["expected_binary_sha256"] = sorted(set(hashes))
        out.append(item)
    return out


def verify_listener_identity(rootfs, *, port, host="",
                             expected_binaries=None,
                             expected_binary_sha256=None,
                             fresh_listener: bool = False, baseline=None,
                             snapshot=None, scan=None) -> dict:
    """Verify the current listener on a port against expected binary identity."""
    condition = {
        "kind": "port", "port": int(port), "host": str(host or ""),
        "fresh_listener": bool(fresh_listener),
    }
    expected_paths = [str(path) for path in (expected_binaries or []) if path]
    if expected_paths:
        condition["expected_binaries"] = expected_paths
    expected_sha = [str(value).lower() for value in
                    (expected_binary_sha256 or []) if value]
    if expected_sha:
        condition["expected_binary_sha256"] = expected_sha
    prepared = prepare_wait_conditions(Path(rootfs), [condition])[0]
    snap = (snapshot if isinstance(snapshot, dict)
            else (scan or scan_process_tree)(rootfs))
    matched = _matching_listeners(snap, prepared, baseline)
    expected = bool(prepared.get("expected_binaries")
                    or prepared.get("expected_binary_sha256"))
    if not snap.get("supported") or not expected:
        verified = None
    else:
        verified = bool(matched)
    return {
        "schema": IDENTITY_SCHEMA,
        "host": str(host or ""),
        "port": int(port),
        "verified": verified,
        "expected_binaries": prepared.get("expected_binaries") or [],
        "expected_binary_sha256":
            prepared.get("expected_binary_sha256") or [],
        "matched": matched[:4],
        "snapshot_summary": snap.get("summary") or {},
    }


def wait_for_runtime(rootfs, conditions, *, timeout: float = 20.0,
                     match: str = "any", poll: float = 0.5,
                     scan=None, baseline: dict | None = None,
                     log=print) -> dict:
    """Poll a runtime snapshot until target port/path conditions appear.

    This is a readiness observation for a probe, not a liveness verdict for
    the firmware.  A timeout returns ``satisfied=False`` plus the last snapshot.
    """
    conditions = [dict(item) for item in (conditions or [])
                  if isinstance(item, dict)]
    if match not in ("any", "all"):
        raise ValueError("match must be 'any' or 'all'")
    if not conditions:
        return {"schema": WAIT_SCHEMA, "requested": False,
                "satisfied": None, "match": match, "conditions": [],
                "polls": 0, "elapsed_s": 0.0}
    scanner = scan or scan_process_tree
    started = time.monotonic()
    deadline = started + max(0.0, float(timeout or 0))
    polls = 0
    last = None
    checks = []
    satisfied = False
    if log:
        log(f"[init-runtime] waiting for {len(conditions)} runtime condition(s) "
            f"up to {timeout}s ({match})")
    while True:
        last = scanner(rootfs)
        polls += 1
        checks = []
        for condition in conditions:
            check = dict(condition)
            if condition.get("kind") == "port":
                matched = _matching_listeners(last, condition, baseline)
                check["matched_listeners"] = [
                    {
                        "protocol": item.get("protocol"),
                        "address": item.get("address"),
                        "port": item.get("port"),
                        "inode": item.get("inode"),
                        "owner_pids": item.get("owner_pids"),
                        "owners": [
                            {
                                "pid": owner.get("pid"),
                                "start_time": owner.get("start_time"),
                                "target_binary": owner.get("target_binary"),
                                "binary_sha256": owner.get("binary_sha256"),
                            }
                            for owner in (item.get("owners") or [])[:4]
                        ],
                    }
                    for item in matched[:4]
                ]
                check["satisfied"] = bool(matched)
            else:
                check["satisfied"] = bool(_condition_satisfied(
                    Path(rootfs), last, condition, baseline))
            checks.append(check)
        truth = [item["satisfied"] for item in checks]
        satisfied = any(truth) if match == "any" else all(truth)
        if satisfied or time.monotonic() >= deadline:
            break
        if poll:
            time.sleep(max(0.0, float(poll)))
    elapsed = round(time.monotonic() - started, 1)
    if log:
        log(f"[init-runtime] wait satisfied={satisfied} "
            f"polls={polls} elapsed={elapsed}s")
    return {"schema": WAIT_SCHEMA, "requested": True,
            "satisfied": bool(satisfied), "match": match,
            "conditions": checks, "polls": polls,
            "elapsed_s": elapsed, "snapshot": last}


class InitRuntimeRunner:
    """Run an init plan with process-tree evidence after each command."""

    def __init__(self, rootfs, *, timeout: float = 8.0, settle: float = 1.0,
                 manage_mounts: bool = True, log=print):
        self.root = Path(rootfs).resolve()
        self.timeout = timeout
        self.settle = settle
        self.manage_mounts = manage_mounts
        self.log = log

    def run(self, *, plan: dict | None = None, keep_running: bool = False,
            max_commands: int = 16, wait_for=None, wait_timeout: float = 20.0,
            wait_match: str = "any") -> dict:
        from mango.dynamic import runtime_env
        from mango.dynamic.adapter_executor import AdapterExecutor

        started = time.monotonic()
        plan = plan or discover_init_plan(self.root, max_commands=max_commands)
        result = {
            "schema": SCHEMA,
            "rootfs": str(self.root),
            "status": "no_init",
            "plan": plan,
            "steps": [],
            "base_runtime": None,
            "final_runtime": None,
            "cleanup": "not_started",
        }
        if not plan.get("steps"):
            result["elapsed_s"] = round(time.monotonic() - started, 1)
            return result

        exe = AdapterExecutor(
            self.root, timeout=max(self.timeout, self.settle + 0.5),
            allowed_host_source_prefixes=("/usr/bin/qemu-",))
        base_mounts = [item["mountpoint"] for item in mounts_under(self.root)]
        result["base_mounts"] = base_mounts
        baseline = scan_process_tree(self.root)
        result["base_runtime"] = baseline
        previous = baseline
        try:
            if self.manage_mounts:
                runtime_env.ensure_runtime_dirs(self.root, log=self.log)
                runtime_env.ensure_proc_mounts(self.root, log=self.log)
                runtime_env.ensure_device_mounts(self.root, log=self.log)
            for index, step in enumerate(plan["steps"]):
                action = {"actions": [{
                    "name": step.get("source") or f"init-{index}",
                    "steps": [{
                        "kind": "start_process",
                        "args": {"argv": step["argv"]},
                    }],
                }]}
                outcome = exe.run(action)
                if self.settle:
                    time.sleep(self.settle)
                snapshot = scan_process_tree(self.root)
                history = outcome.get("history") or []
                last = history[-1] if history else {}
                direct = last.get("result") or {}
                tail = {}
                pid = direct.get("pid")
                if pid is not None:
                    for item in exe.process_tails(limit=8000):
                        if item.get("pid") == pid:
                            tail = item
                            break
                else:
                    error = last.get("error") or ""
                    if error:
                        direct = {"error": error}
                new_pids, new_listeners = _snapshot_diff(previous, snapshot)
                self.log(
                    f"[init-runtime] {index + 1}/{len(plan['steps'])} "
                    f"{step.get('source')} status={outcome.get('status')} "
                    f"pid={pid} new_pids={new_pids} "
                    f"new_listeners={[(x.get('protocol'), x.get('address'), x.get('port')) for x in new_listeners]}")
                result["steps"].append({
                    "index": index,
                    "kind": step.get("kind"),
                    "source": step.get("source"),
                    "argv": step.get("argv"),
                    "command": step.get("command"),
                    "script": step.get("script"),
                    "executor_status": outcome.get("status"),
                    "executor_error": last.get("error"),
                    "direct_process": {
                        "pid": pid,
                        "alive": tail.get("returncode") is None if tail else None,
                        "returncode": tail.get("returncode")
                        if tail else direct.get("returncode"),
                        "log_tail": tail.get("output") if tail else
                        (direct.get("output") or ""),
                    },
                    "snapshot": snapshot,
                    "new_pids": new_pids,
                    "new_listeners": new_listeners,
                })
                previous = snapshot
            final = None
            if wait_for:
                wait_conditions = prepare_wait_conditions(
                    self.root, wait_for)
                wait_result = wait_for_runtime(
                    self.root, wait_conditions, timeout=wait_timeout,
                    match=wait_match, baseline=baseline, log=self.log)
                final = wait_result.pop("snapshot", None)
                result["wait"] = wait_result
            if final is None:
                final = scan_process_tree(self.root)
            result["final_runtime"] = final
            started_steps = sum(
                1 for item in result["steps"]
                if item["direct_process"].get("pid") is not None)
            result["started_steps"] = started_steps
            result["failed_steps"] = len(result["steps"]) - started_steps
            result["status"] = "observed" if started_steps else "failed"
            whole_pids, whole_listeners = _snapshot_diff(baseline, final)
            result["new_pids_overall"] = whole_pids
            result["new_listeners_overall"] = whole_listeners
            from mango.dynamic.init_runtime_blockers import (
                extract_init_runtime_blockers, summarize_init_blockers,
                suggest_init_interventions,
            )
            blockers = extract_init_runtime_blockers(result)
            result["blockers"] = blockers
            result["blocker_summary"] = summarize_init_blockers(blockers)
            result["intervention_candidates"] = suggest_init_interventions(
                blockers)
        except Exception as exc:                       # noqa: BLE001
            result["status"] = "error"
            result["error"] = f"{type(exc).__name__}: {exc}"
            try:
                result["final_runtime"] = scan_process_tree(self.root)
            except Exception:
                pass
        finally:
            if not keep_running:
                try:
                    exe.terminate_children()
                    result["cleanup"] = "terminated"
                except Exception as exc:               # noqa: BLE001
                    result["cleanup_error"] = f"{type(exc).__name__}: {exc}"
                if self.manage_mounts:
                    try:
                        result["mount_cleanup"] = release_new_mounts(
                            self.root, base_mounts, log=self.log)
                    except Exception as exc:           # noqa: BLE001
                        result["mount_cleanup_error"] = (
                            f"{type(exc).__name__}: {exc}")
            else:
                result["cleanup"] = "kept_running"
            result["elapsed_s"] = round(time.monotonic() - started, 1)
        return result


def compact_result(result: dict | None, *, max_processes: int = 30,
                   max_listeners: int = 10,
                   log_tail_chars: int = 600) -> dict:
    """Small JSON view for repair prompts and summary evidence."""
    result = result if isinstance(result, dict) else {}
    plan = result.get("plan") if isinstance(result.get("plan"), dict) else {}
    final = (result.get("final_runtime")
             if isinstance(result.get("final_runtime"), dict) else {})

    def compact_process(item: dict) -> dict:
        return {
            "pid": item.get("pid"),
            "ppid": item.get("ppid"),
            "state": item.get("state"),
            "name": item.get("name"),
            "target_argv": item.get("target_argv"),
            "target_binary": item.get("target_binary"),
            "binary_sha256": item.get("binary_sha256"),
            "start_time": item.get("start_time"),
            "wchan": item.get("wchan"),
        }

    def compact_listener(item: dict) -> dict:
        return {
            "protocol": item.get("protocol"),
            "address": item.get("address"),
            "port": item.get("port"),
            "state": item.get("state"),
            "owner_pids": item.get("owner_pids"),
            "owners": [
                {
                    "pid": owner.get("pid"),
                    "start_time": owner.get("start_time"),
                    "target_binary": owner.get("target_binary"),
                    "binary_sha256": owner.get("binary_sha256"),
                }
                for owner in (item.get("owners") or [])[:4]
            ],
        }

    steps = []
    for step in (result.get("steps") or [])[:32]:
        direct = step.get("direct_process") or {}
        steps.append({
            "index": step.get("index"),
            "kind": step.get("kind"),
            "source": step.get("source"),
            "argv": step.get("argv"),
            "command": step.get("command"),
            "script": step.get("script"),
            "executor_status": step.get("executor_status"),
            "executor_error": step.get("executor_error"),
            "direct_process": {
                "pid": direct.get("pid"),
                "alive": direct.get("alive"),
                "returncode": direct.get("returncode"),
                "log_tail": str(direct.get("log_tail") or "")[-log_tail_chars:],
            },
            "new_pids": step.get("new_pids") or [],
            "new_listeners": [
                compact_listener(item)
                for item in (step.get("new_listeners") or [])[:max_listeners]
            ],
        })
    return {
        "schema": result.get("schema"),
        "status": result.get("status"),
        "mode": plan.get("mode"),
        "source": plan.get("source"),
        "warnings": (plan.get("warnings") or [])[:12],
        "started_steps": result.get("started_steps"),
        "failed_steps": result.get("failed_steps"),
        "cleanup": result.get("cleanup"),
        "elapsed_s": result.get("elapsed_s"),
        "steps": steps,
        "processes": [
            compact_process(item)
            for item in (final.get("processes") or [])[:max_processes]
        ],
        "listeners": [
            compact_listener(item)
            for item in (final.get("listeners") or [])[:max_listeners]
        ],
        "blockers": (result.get("blockers")
                     or final.get("blockers") or [])[:20],
        "blocker_summary": result.get("blocker_summary") or {},
        "intervention_candidates": (
            result.get("intervention_candidates") or [])[:12],
        "mounts": [
            {"mountpoint": item.get("mountpoint"),
             "fstype": item.get("fstype")}
            for item in (final.get("mounts") or [])[:20]
        ],
        "summary": final.get("summary") or {},
        "mount_cleanup": [
            {"mountpoint": item.get("mountpoint"),
             "released": item.get("released")}
            for item in (result.get("mount_cleanup") or [])
        ],
        "snapshot": result.get("snapshot"),
        "wait": result.get("wait"),
        "error": result.get("error"),
    }


def run_with_snapshot(rootfs, *, timeout: float = 8.0, settle: float = 2.0,
                      max_commands: int = 8, wait_for=None,
                      wait_timeout: float = 20.0, wait_match: str = "any",
                      log=print) -> dict:
    """Run an init attempt and restore the rootfs before returning.

    This is intended for diagnostic probes and the standalone CLI.  It
    restores process/mount state through InitRuntimeRunner and filesystem
    state through DirectorySnapshot.  It does not restore network interfaces
    or kernel settings created by init scripts.
    """
    from mango.dynamic import runtime_env
    from mango.dynamic.runtime_agent import DirectorySnapshot

    plan = discover_init_plan(rootfs, max_commands=max_commands)
    if not plan.get("steps"):
        return InitRuntimeRunner(
            rootfs, timeout=timeout, settle=settle, log=log).run(
                plan=plan, keep_running=False, max_commands=max_commands,
                wait_for=wait_for, wait_timeout=wait_timeout,
                wait_match=wait_match)
    temp = Path(tempfile.mkdtemp(prefix="mango-init-snapshot-"))
    snapshot_path = temp / "rootfs.snapshot"
    snap = DirectorySnapshot(rootfs, snapshot_path=snapshot_path)
    result = None
    try:
        runtime_env.release_proc_mounts(rootfs, log=log)
        snap.create()
        result = InitRuntimeRunner(
            rootfs, timeout=timeout, settle=settle, log=log).run(
                plan=plan, keep_running=False, max_commands=max_commands,
                wait_for=wait_for, wait_timeout=wait_timeout,
                wait_match=wait_match)
    finally:
        try:
            if snap.created:
                snap.restore()
        finally:
            shutil.rmtree(temp, ignore_errors=True)
    if result is not None:
        result["snapshot"] = {
            "created": True, "restored": True,
            "path": str(snapshot_path),
        }
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Observe or execute a Firmwell-style init chain")
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--plan-only", action="store_true")
    parser.add_argument("--keep-running", action="store_true")
    parser.add_argument("--snapshot", action="store_true",
                        help="restore rootfs files after the probe")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--settle", type=float, default=1.0)
    parser.add_argument("--max-commands", type=int, default=16)
    parser.add_argument("--wait-port", type=int)
    parser.add_argument("--wait-host", default="")
    parser.add_argument("--wait-binary", action="append", default=[],
                        help="rootfs-absolute expected listener binary path")
    parser.add_argument("--wait-path", action="append", default=[])
    parser.add_argument("--wait-timeout", type=float, default=20.0)
    parser.add_argument("--wait-match", choices=("any", "all"), default="any")
    parser.add_argument("--no-manage-mounts", action="store_true")
    parser.add_argument("--json-out")
    args = parser.parse_args(argv)
    if args.keep_running and args.snapshot:
        parser.error("--keep-running and --snapshot are mutually exclusive")
    if args.snapshot and args.no_manage_mounts:
        parser.error("--snapshot requires mount management")
    plan = discover_init_plan(args.rootfs, max_commands=args.max_commands)
    wait_for = []
    if args.wait_port is not None:
        port_condition = {"kind": "port", "port": args.wait_port,
                          "host": args.wait_host}
        if args.wait_binary:
            port_condition["expected_binaries"] = list(args.wait_binary)
        wait_for.append(port_condition)
    for path in args.wait_path:
        wait_for.append({"kind": "path", "path": path})
    if args.plan_only:
        result = plan
    else:
        if os.name != "posix":
            print("init runtime execution requires a POSIX host")
            if args.json_out:
                Path(args.json_out).write_text(json.dumps(
                    {"schema": SCHEMA, "status": "unsupported",
                     "error": "requires POSIX host", "plan": plan},
                    ensure_ascii=False, indent=2), encoding="utf-8")
            return 2
        if args.snapshot:
            result = run_with_snapshot(
                args.rootfs, timeout=args.timeout, settle=args.settle,
                max_commands=args.max_commands, wait_for=wait_for,
                wait_timeout=args.wait_timeout, wait_match=args.wait_match)
        else:
            result = InitRuntimeRunner(
                args.rootfs, timeout=args.timeout, settle=args.settle,
                manage_mounts=not args.no_manage_mounts,
            ).run(plan=plan, keep_running=args.keep_running,
                  max_commands=args.max_commands, wait_for=wait_for,
                  wait_timeout=args.wait_timeout, wait_match=args.wait_match)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    print(text)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    return 0 if result.get("status", "planned") != "error" else 1


if __name__ == "__main__":
    raise SystemExit(main())

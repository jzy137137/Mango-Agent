"""Execute the minimal adapter step kinds on a clean rootfs copy.

This is intentionally a small, guarded executor for Hybrid Discovery drafts.
All target paths are chroot-style; symlinks are resolved inside the rootfs
(never against the host root).  A snapshot is taken by the caller/CLI, and a
failed run can be restored.
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import signal
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from mango.dynamic import runtime_env
from mango.dynamic.runtime_agent import DirectorySnapshot

HOST_BIN_DIR = Path("/usr/bin")


def _resolve_host_source(src):
    """Allow a bare qemu-*-static name to resolve to /usr/bin/<name>."""
    if not src:
        return None
    path = Path(str(src))
    if path.is_file():
        return path
    if not path.is_absolute():
        candidate = HOST_BIN_DIR / path.name
        if candidate.is_file():
            return candidate
    return None


def _expand_process_env(values: dict, base: dict) -> dict:
    """Expand $PATH/${PATH} in adapter process env instead of literal values."""
    def replace(match):
        return str(base.get(match.group(1) or match.group(2), ""))
    return {str(k): re.sub(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))",
                           replace, str(v))
            for k, v in values.items()}


class AdapterStepError(RuntimeError):
    pass


def sysv_shm_ids() -> set[str]:
    """IDs from ``ipcs -m`` (empty on Windows/no ipcs)."""
    if os.name != "posix":
        return set()
    try:
        out = subprocess.run(["ipcs", "-m"], capture_output=True, text=True,
                             timeout=5).stdout
    except Exception:
        return set()
    ids = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("0x") and parts[1].isdigit():
            ids.add(parts[1])
    return ids


def cleanup_new_sysv_shm(before: set[str]) -> list[str]:
    new = sorted(sysv_shm_ids() - set(before))
    for shmid in new:
        try:
            subprocess.run(["ipcrm", "-m", shmid], capture_output=True, timeout=5)
        except Exception:
            pass
    return new


def heal_placeholder_symlinks(root) -> list[dict]:
    """Restore symlinks that an unpacker stored as small text placeholders."""
    root = Path(root).resolve()
    fixed = []
    for p in root.rglob("*"):
        if not p.is_file() or p.is_symlink():
            continue
        try:
            if p.stat().st_size > 256:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if not data or b"\x00" in data or b"\n" in data:
            continue
        text = data.decode("utf-8", "ignore").strip()
        if not text:
            continue
        target = (root / text.lstrip("/")) if text.startswith("/") else (p.parent / text)
        if target != p and target.exists():
            rel = p.relative_to(root).as_posix()
            try:
                p.unlink()
                os.symlink(text, p)
                fixed.append({"path": rel, "target": text})
            except OSError:
                pass
    return fixed


def evaluate_acceptance(adapter: dict, history: list[dict], root=None) -> dict:
    """Evaluate explicit acceptance checks over executed step history.

    ``acceptance`` is a list of checks (all must pass):
      {"kind":"http_body_contains","text":"index.asp"}
      {"kind":"http_body_contains_all","texts":["a","b"]}
      {"kind":"http_status","status":200}
      {"kind":"http_last_status","status":200}
      {"kind":"http_last_body_not_contains","text":"login.asp"}
      {"kind":"file_exists","path":"/var/etc/nvram.conf"}
    """
    spec = adapter.get("acceptance")
    if not spec:
        return {"present": False, "passed": None, "checks": []}
    checks = spec if isinstance(spec, list) else [spec]
    results = []
    for check in checks:
        kind = check.get("kind")
        ok = False
        detail = ""
        http = [h for h in history
                if (h.get("step") or {}).get("kind") == "http_request"
                and isinstance(h.get("result"), dict)]
        if kind == "http_body_contains":
            text = str(check.get("text", "")).lower()
            ok = any(text in str(h["result"].get("body", "")).lower()
                     for h in http)
        elif kind == "http_body_contains_all":
            texts = [str(t).lower() for t in check.get("texts", [])]
            ok = bool(texts) and any(
                all(t in str(h["result"].get("body", "")).lower() for t in texts)
                for h in http)
        elif kind == "http_status":
            status = check.get("status")
            ok = any(h["result"].get("status") == status for h in http)
        elif kind == "http_last_status":
            ok = bool(http) and http[-1]["result"].get("status") == check.get("status")
        elif kind == "http_last_body_not_contains":
            text = str(check.get("text", "")).lower()
            ok = bool(http) and bool(text) and text not in str(
                http[-1]["result"].get("body", "")).lower()
        elif kind == "file_exists" and root is not None:
            try:
                ok = resolve_in_rootfs(root, check["path"]).exists()
            except Exception as exc:
                detail = str(exc)
        else:
            detail = f"unsupported acceptance check: {kind}"
        results.append({"kind": kind, "ok": bool(ok), "detail": detail})
    return {"present": True, "passed": all(r["ok"] for r in results),
            "checks": results}


def _split(path: str) -> list[str]:
    return [p for p in str(path).replace("\\", "/").split("/")
            if p not in ("", ".")]


def resolve_in_rootfs(root, path: str, max_hops: int = 40) -> Path:
    """Resolve a chroot-style path while keeping absolute symlink targets in rootfs."""
    root = Path(root).resolve()
    parts = _split(path)
    cur = root
    hops = 0
    while parts:
        comp = parts.pop(0)
        if comp == "..":
            if cur == root:
                raise AdapterStepError(f"path escapes rootfs: {path}")
            cur = cur.parent
            continue
        cand = cur / comp
        if cand.is_symlink():
            hops += 1
            if hops > max_hops:
                raise AdapterStepError(f"symlink loop: {path}")
            target = os.readlink(cand)
            tparts = _split(target)
            if target.startswith("/"):
                cur = root
            else:
                cur = cand.parent
            parts = tparts + parts
            continue
        cur = cand
    if cur != root and root not in cur.parents:
        raise AdapterStepError(f"path escapes rootfs: {path}")
    return cur


def resolve_parent_in_rootfs(root, path: str) -> Path:
    parts = _split(path)
    if not parts:
        raise AdapterStepError("cannot use rootfs top as a link path")
    parent = resolve_in_rootfs(root, "/".join(parts[:-1]) or ".")
    return parent / parts[-1]


class AdapterExecutor:
    SUPPORTED = {"mkdir", "symlink", "symlink_glob", "copy_file", "copy_tree",
                 "patch_file",
                 "copy_host_file", "write_text", "write_nvram_defaults",
                 "chroot_exec", "start_process", "wait_port", "wait_path",
                 "http_request",
                 "ensure_dummy_interface"}

    def __init__(self, rootfs, *, timeout=10, http_host="127.0.0.1",
                 http_port=80, allowed_host_source_prefixes=None):
        self.root = Path(rootfs).resolve()
        self.timeout = timeout
        self.http_host = http_host
        self.http_port = http_port
        self.history = []
        self._processes = []
        self._created_interfaces = []
        self._cookies = {}
        self.allowed_host_source_prefixes = allowed_host_source_prefixes

    def preflight(self, adapter: dict) -> list[str]:
        """Static checks before spending a sandbox run on an adapter."""
        warnings = []
        for ai, action in enumerate(adapter.get("actions") or []):
            for si, step in enumerate(action.get("steps") or []):
                kind = step.get("kind")
                args = step.get("args") or {}
                where = f"action[{ai}] {action.get('name')} step[{si}]"
                if kind not in self.SUPPORTED:
                    warnings.append(f"{where}: unsupported step kind {kind!r}")
                    continue
                if kind == "copy_file":
                    try:
                        ok = resolve_in_rootfs(self.root, args["src"]).is_file()
                    except Exception as exc:
                        warnings.append(f"{where}: bad copy source {args.get('src')!r}: {exc}")
                        continue
                    if not ok:
                        warnings.append(
                            f"{where}: copy_file source does not exist: {args.get('src')}")
                elif kind == "patch_file":
                    try:
                        ok = resolve_in_rootfs(self.root, args["path"]).is_file()
                    except Exception as exc:
                        warnings.append(f"{where}: bad patch_file path {args.get('path')!r}: {exc}")
                        continue
                    if not ok:
                        warnings.append(
                            f"{where}: patch_file target does not exist: {args.get('path')}")
                elif kind == "copy_tree":
                    try:
                        ok = resolve_in_rootfs(self.root, args["src"]).is_dir()
                    except Exception as exc:
                        warnings.append(f"{where}: bad copy_tree source {args.get('src')!r}: {exc}")
                        continue
                    if not ok:
                        warnings.append(
                            f"{where}: copy_tree source does not exist: {args.get('src')}")
                elif kind == "copy_host_file":
                    src = args.get("src")
                    resolved = _resolve_host_source(src)
                    if resolved is None:
                        warnings.append(f"{where}: host copy source does not exist: {src}")
                    elif (self.allowed_host_source_prefixes is not None and
                          not str(resolved).startswith(self.allowed_host_source_prefixes)):
                        warnings.append(
                            f"{where}: host source outside allowlist: {src}")
                elif kind in ("chroot_exec", "start_process"):
                    argv = args.get("argv") or []
                    if not argv:
                        warnings.append(f"{where}: {kind} requires argv")
                    elif str(argv[0]).startswith("/"):
                        try:
                            ok = resolve_in_rootfs(self.root, argv[0]).exists()
                        except Exception:
                            ok = False
                        if not ok:
                            warnings.append(
                                f"{where}: executable does not exist: {argv[0]}")
                    if kind == "start_process" and args.get("cwd"):
                        try:
                            cwd_ok = resolve_in_rootfs(
                                self.root, str(args["cwd"])).is_dir()
                        except Exception:
                            cwd_ok = False
                        if not cwd_ok:
                            warnings.append(
                                f"{where}: cwd does not exist: {args['cwd']}")
        return warnings

    def _run_step(self, step: dict):
        if not isinstance(step, dict):
            raise AdapterStepError("step must be an object")
        kind = step.get("kind")
        args = step.get("args") or {}
        if kind not in self.SUPPORTED:
            raise AdapterStepError(f"unsupported step kind: {kind}")
        fn = getattr(self, "step_" + kind)
        return fn(args)

    def step_mkdir(self, args):
        removed = []
        converted = []
        for _ in range(8):
            path = resolve_in_rootfs(self.root, args["path"])
            probe = path
            blocker = None
            while probe != self.root:
                if probe.exists() and not probe.is_dir():
                    blocker = probe
                    break
                probe = probe.parent
            if blocker is None:
                path.mkdir(parents=True, exist_ok=True)
                return {"ok": True, "path": str(args["path"]),
                        **({"removed_empty_files": removed} if removed else {}),
                        **({"converted_path_placeholders": converted}
                           if converted else {})}
            if blocker.is_file():
                rel = str(blocker.relative_to(self.root))
                if blocker.stat().st_size == 0:
                    blocker.unlink()
                    removed.append(rel)
                    continue
                if blocker.stat().st_size <= 256:
                    raw = blocker.read_bytes().decode("utf-8", "ignore").strip()
                    if raw and "/" in raw and "\n" not in raw:
                        blocker.unlink()
                        os.symlink(raw, blocker)
                        converted.append({"path": rel, "target": raw})
                        continue
            raise AdapterStepError(
                f"path component is a non-directory file: {blocker}")
        raise AdapterStepError(f"too many placeholder conversions: {args['path']}")

    def step_symlink(self, args):
        link_arg, target = args["link"], args["target"]
        link = resolve_parent_in_rootfs(self.root, link_arg)
        if link.is_symlink():
            if os.readlink(link) == target:
                return {"ok": True, "path": link_arg, "noop": True}
            link.unlink()
        elif link.exists():
            raise AdapterStepError(f"refuse to replace existing file: {link_arg}")
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, link)
        return {"ok": True, "path": link_arg, "target": target}

    def step_symlink_glob(self, args):
        pattern = str(args["glob"]).lstrip("/")
        dest = resolve_in_rootfs(self.root, args["dest_dir"])
        dest.mkdir(parents=True, exist_ok=True)
        matched = [p for p in self.root.glob(pattern) if p.is_file() or p.is_symlink()]
        for src in matched:
            link = dest / src.name
            if link.is_symlink():
                if os.readlink(link) == "/" + src.relative_to(self.root).as_posix():
                    continue
                link.unlink()
            elif link.exists():
                raise AdapterStepError(f"refuse to replace existing file: {link}")
            os.symlink("/" + src.relative_to(self.root).as_posix(), link)
        return {"ok": bool(matched), "matched": len(matched),
                "dest_dir": args["dest_dir"]}

    def step_copy_file(self, args):
        src = resolve_in_rootfs(self.root, args["src"])
        dst = resolve_in_rootfs(self.root, args["dst"])
        if not src.is_file():
            raise AdapterStepError(f"source not a file: {args['src']}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return {"ok": True, "src": args["src"], "dst": args["dst"]}

    def step_copy_tree(self, args):
        src = resolve_in_rootfs(self.root, args["src"])
        dst = resolve_in_rootfs(self.root, args["dst"])
        if not src.is_dir():
            raise AdapterStepError(f"source not a directory: {args['src']}")
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True,
                        copy_function=shutil.copy2)
        count = sum(1 for p in dst.rglob("*") if p.is_file())
        return {"ok": True, "src": args["src"], "dst": args["dst"],
                "files_after": count}

    def step_patch_file(self, args):
        path = resolve_in_rootfs(self.root, args["path"])
        if not path.is_file():
            raise AdapterStepError(f"patch_file target not a file: {args['path']}")
        offset = int(args["offset"])
        patch = bytes.fromhex(str(args["hex"]))
        raw = bytearray(path.read_bytes())
        if offset < 0 or offset + len(patch) > len(raw):
            raise AdapterStepError(
                f"patch_file out of range: offset {offset} len {len(patch)}")
        before = bytes(raw[offset:offset + len(patch)])
        if before == patch:
            return {"ok": True, "path": args["path"], "offset": offset,
                    "noop": True, "hex": patch.hex()}
        raw[offset:offset + len(patch)] = patch
        path.write_bytes(raw)
        return {"ok": True, "path": args["path"], "offset": offset,
                "before_hex": before.hex(), "hex": patch.hex()}

    def step_copy_host_file(self, args):
        src = _resolve_host_source(args["src"])
        if src is None:
            raise AdapterStepError(f"host source not a file: {args['src']}")
        src = src.resolve()
        dst = resolve_in_rootfs(self.root, args["dst"])
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists() and not dst.is_file():
            if dst.is_dir():
                raise AdapterStepError(f"host copy destination is a directory: {args['dst']}")
            dst.unlink()
        shutil.copy2(src, dst)
        return {"ok": True, "src": args["src"], "dst": args["dst"]}

    def step_write_text(self, args):
        path = resolve_in_rootfs(self.root, args["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(args.get("text", "")), encoding="utf-8")
        return {"ok": True, "path": args["path"], "bytes": path.stat().st_size}

    def step_write_nvram_defaults(self, args):
        from mango.dynamic import nvram_defaults

        generated = nvram_defaults.generate_from_rootfs(self.root)
        if generated.get("status") != "generated":
            raise AdapterStepError(
                "cannot generate NVRAM from rootfs defaults: "
                + str(generated.get("reason") or "unavailable"))
        path = resolve_in_rootfs(self.root, args.get("path") or "/dev/nvram")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(generated["text"], encoding="utf-8")
        return {
            "ok": True, "path": str(args.get("path") or "/dev/nvram"),
            "bytes": path.stat().st_size, "keys": generated.get("keys"),
            "sources_used": generated.get("sources_used") or [],
            "synthetic_keys": generated.get("synthetic_keys") or [],
            "sha256": generated.get("sha256"),
        }

    def _qemu_args(self, argv):
        candidates = sorted(self.root.glob("qemu-*-static"))
        qemu = candidates[0] if candidates else None
        try:
            target = resolve_in_rootfs(self.root, str(argv[0]))
            header = target.read_bytes()[:20]
            if len(header) >= 20 and header[:4] == b"\x7fELF":
                endian = "<" if header[5] == 1 else ">" if header[5] == 2 else None
                if endian:
                    machine = struct.unpack_from(endian + "H", header, 18)[0]
                    bits = 64 if header[4] == 2 else 32
                    table = {(3, 32): "i386", (62, 64): "x86_64",
                             (40, 32): "arm" if header[5] == 1 else "armeb",
                             (183, 64): "aarch64",
                             (8, 32): "mipsel" if header[5] == 1 else "mips",
                             (8, 64): "mips64el" if header[5] == 1 else "mips64"}
                    want = "qemu-" + table.get((machine, bits), "") + "-static"
                    for candidate in candidates:
                        if candidate.name == want:
                            qemu = candidate
                            break
                    if qemu is None or qemu.name != want:
                        host_qemu = _resolve_host_source(want)
                        if host_qemu is not None:
                            shutil.copy2(host_qemu, self.root / want)
                            qemu = self.root / want
        except Exception:
            pass
        if qemu is None:
            # Some rehosting hosts register binfmt_misc and can run foreign
            # binaries directly inside chroot.  Do not require a qemu binary
            # to be copied into every rootfs; fall back to the host loader.
            return ["chroot", str(self.root), *argv]
        return ["chroot", str(self.root), "/" + qemu.name, *argv]

    def step_chroot_exec(self, args):
        argv = args.get("argv") or []
        env = dict(os.environ)
        env.update(_expand_process_env(args.get("env") or {}, os.environ))
        result = subprocess.run(self._qemu_args(argv), capture_output=True,
                                text=True, timeout=self.timeout, env=env)
        if args.get("stdout_to"):
            target = resolve_in_rootfs(self.root, args["stdout_to"])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(result.stdout, encoding="utf-8")
        return {"ok": result.returncode == 0, "returncode": result.returncode,
                "stdout": result.stdout[-500:], "stderr": result.stderr[-500:]}

    def step_start_process(self, args):
        argv = args.get("argv") or []
        if not argv:
            raise AdapterStepError("start_process requires argv")
        log = tempfile.NamedTemporaryFile(prefix="adapter-proc-", suffix=".log",
                                          delete=False)
        env = dict(os.environ)
        env.update(_expand_process_env(args.get("env") or {}, os.environ))
        cwd = args.get("cwd")
        host_cwd = None
        if cwd:
            host_cwd = resolve_in_rootfs(self.root, str(cwd))
            if not host_cwd.is_dir():
                raise AdapterStepError(
                    f"start_process cwd is not a directory: {cwd}")
        kwargs = {"stdout": log, "stderr": subprocess.STDOUT,
                  "start_new_session": True, "env": env}
        if host_cwd is not None:
            qemu_files = sorted(self.root.glob("qemu-*-static"))
            inside_cwd = "/" + host_cwd.relative_to(self.root).as_posix()
            cmd = (["/" + qemu_files[0].name, *argv] if qemu_files
                   else list(argv))

            def _enter_chroot_and_cwd():
                os.chroot(str(self.root))
                os.chdir(inside_cwd)

            kwargs["preexec_fn"] = _enter_chroot_and_cwd
        else:
            cmd = self._qemu_args(argv)
        proc = subprocess.Popen(cmd, **kwargs)
        self._processes.append({"proc": proc, "log": log.name})
        time.sleep(0.5)
        rc = proc.poll()
        if rc is None:
            return {"ok": True, "pid": proc.pid, "log": log.name}
        try:
            text = Path(log.name).read_text(errors="replace")[-800:]
        except OSError:
            text = ""
        return {"ok": rc == 0, "pid": proc.pid, "returncode": rc,
                "daemonized": rc == 0,
                "output": text}

    def terminate_children(self):
        for item in self._processes:
            proc = item["proc"]
            # proc may already have exited while a daemon child (same new
            # session/process-group) still holds the port. Kill the group
            # even when the original Popen returned.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                if proc.poll() is None:
                    try:
                        proc.terminate()
                    except OSError:
                        pass
        deadline = time.time() + 2
        while time.time() < deadline:
            alive = False
            for item in self._processes:
                try:
                    os.killpg(item["proc"].pid, 0)
                    alive = True
                except OSError:
                    pass
            if not alive:
                break
            time.sleep(0.05)
        for item in self._processes:
            proc = item["proc"]
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
        # A daemon can double-fork + setsid and leave the Popen process group.
        # Every process launched via our chroot still has /proc/<pid>/root
        # pointing at this exact rootfs; terminate those as well.
        if os.name == "posix" and Path("/proc").is_dir():
            def rootfs_pids():
                found = []
                for entry in Path("/proc").iterdir():
                    if not entry.name.isdigit() or int(entry.name) == os.getpid():
                        continue
                    try:
                        if os.path.realpath(os.readlink(entry / "root")) == str(self.root):
                            found.append(int(entry.name))
                    except OSError:
                        continue
                return found
            for pid in rootfs_pids():
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
            deadline = time.time() + 2
            while time.time() < deadline and rootfs_pids():
                time.sleep(0.05)
            for pid in rootfs_pids():
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

    def process_tails(self, *, limit: int = 800) -> list[dict]:
        tails = []
        for item in self._processes:
            proc = item["proc"]
            try:
                text = Path(item["log"]).read_text(
                    errors="replace")[-max(1, int(limit)):]
            except OSError:
                text = ""
            tails.append({"pid": proc.pid, "returncode": proc.poll(),
                          "output": text})
        return tails

    def step_wait_port(self, args):
        port = int(args.get("port", self.http_port))
        host = args.get("host", self.http_host)
        deadline = time.time() + float(args.get("timeout", self.timeout))
        while time.time() < deadline:
            try:
                with socket.create_connection((host, port), timeout=1):
                    return {"ok": True, "host": host, "port": port}
            except OSError:
                time.sleep(0.2)
        return {"ok": False, "port": port, "error": "port timed out"}

    def step_http_request(self, args):
        port = int(args.get("port", self.http_port))
        host = args.get("host", self.http_host)
        method = args.get("method", "GET")
        path = args.get("path", "/")
        if not str(path).startswith("/"):
            path = "/" + str(path)
        headers = dict(args.get("headers") or {})
        auth = args.get("auth")
        if isinstance(auth, str) and auth:
            headers["Authorization"] = auth
        elif isinstance(auth, dict):
            scheme = str(auth.get("type", "basic")).lower()
            if scheme == "basic":
                raw = f"{auth.get('username', '')}:{auth.get('password', '')}"
                headers["Authorization"] = "Basic " + base64.b64encode(
                    raw.encode("utf-8")).decode("ascii")
            elif scheme == "bearer" and auth.get("token"):
                headers["Authorization"] = "Bearer " + str(auth["token"])
        if args.get("dhmapi_without_login"):
            try:
                from mango.dynamic.m60_dhmapi import without_login_auth
                headers["API-AUTH"] = without_login_auth(
                    str(args["dhmapi_without_login"]))
            except Exception as exc:
                raise AdapterStepError(
                    f"dhmapi_without_login failed: {type(exc).__name__}: {exc}")
        body = args.get("body")
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        if str(method).upper() in {"GET", "HEAD"} and body == "":
            # Some embedded HTTP servers reject GET with Content-Length: 0
            # (D-Link M60 httpd returns 501).  Do not materialize an empty
            # request body for methods that normally have none.
            body = None
        redirects = []
        max_redirects = int(args.get("follow_redirects", 3))
        reply = None
        data = b""
        for hop in range(max_redirects + 1):
            hop_headers = dict(headers)
            if self._cookies:
                hop_headers.setdefault("Cookie", "; ".join(
                    f"{k}={v}" for k, v in self._cookies.items()))
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
            try:
                conn.request(method, path, body=body, headers=hop_headers)
                reply = conn.getresponse()
                data = reply.read(20000)
                response_headers = dict(reply.getheaders())
                for raw in (reply.headers.get_all("Set-Cookie") or []):
                    first = raw.split(";", 1)[0]
                    if "=" in first:
                        name, value = first.split("=", 1)
                        self._cookies[name.strip()] = value.strip()
            finally:
                conn.close()
            location = reply.getheader("Location")
            if (reply.status in (301, 302, 303, 307, 308) and location
                    and hop < max_redirects):
                target = urlsplit(urljoin(f"http://{host}:{port}", location))
                if target.hostname == host:
                    redirects.append({"status": reply.status,
                                      "location": location})
                    path = target.path or "/"
                    if target.query:
                        path += "?" + target.query
                    if reply.status in (301, 302, 303):
                        method, body = "GET", None
                    continue
            break
        return {"ok": 200 <= reply.status < 500, "status": reply.status,
                "body": data.decode(errors="replace")[:12000],
                "headers": response_headers, "redirects": redirects}

    def step_ensure_dummy_interface(self, args):
        name = args["name"]
        cidr = args.get("cidr")
        exists = subprocess.run(["ip", "link", "show", name],
                                capture_output=True, text=True)
        created = False
        if exists.returncode != 0:
            r = subprocess.run(["ip", "link", "add", name, "type", "dummy"],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise AdapterStepError(f"cannot create interface {name}: {r.stderr[:300]}")
            self._created_interfaces.append(name)
            created = True
        if cidr:
            r = subprocess.run(["ip", "addr", "add", cidr, "dev", name],
                               capture_output=True, text=True)
            if r.returncode != 0 and "File exists" not in r.stderr:
                raise AdapterStepError(f"cannot add {cidr} to {name}: {r.stderr[:300]}")
        r = subprocess.run(["ip", "link", "set", name, "up"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AdapterStepError(f"cannot bring up {name}: {r.stderr[:300]}")
        return {"ok": True, "interface": name, "cidr": cidr, "created": created}

    def step_wait_path(self, args):
        path = resolve_in_rootfs(self.root, args["path"])
        timeout = float(args.get("timeout", self.timeout))
        deadline = time.time() + timeout
        while time.time() < deadline:
            if path.exists() or path.is_symlink():
                return {"ok": True, "path": args["path"]}
            time.sleep(0.1)
        return {"ok": False, "path": args["path"], "error": "path timed out"}

    def cleanup_interfaces(self):
        for name in list(self._created_interfaces):
            subprocess.run(["ip", "link", "del", name], capture_output=True)
        self._created_interfaces = []

    def runtime_snapshot(self) -> dict:
        """Process/listener evidence for the firmware currently in this rootfs."""
        try:
            from mango.dynamic import init_runtime
            return init_runtime.scan_process_tree(self.root)
        except Exception as exc:                       # noqa: BLE001
            return {"schema": "mango-runtime-snapshot/1",
                    "supported": False, "rootfs": str(self.root),
                    "processes": [], "listeners": [],
                    "error": f"{type(exc).__name__}: {exc}"}

    def _with_runtime(self, result: dict) -> dict:
        result["runtime"] = self.runtime_snapshot()
        return result

    def run(self, adapter: dict) -> dict:
        self.history = []
        started = time.time()
        for ai, action in enumerate(adapter.get("actions") or []):
            for si, step in enumerate(action.get("steps") or []):
                try:
                    result = self._run_step(step)
                except Exception as exc:
                    self.history.append({
                        "action_index": ai, "action": action.get("name"),
                        "step_index": si, "step": step,
                        "error": f"{type(exc).__name__}: {exc}",
                    })
                    return self._with_runtime({
                        "status": "step_failed",
                        "elapsed_s": round(time.time() - started, 1),
                        "failed_action": action.get("name"),
                        "history": self.history})
                self.history.append({
                    "action_index": ai, "action": action.get("name"),
                    "step_index": si, "step": step, "result": result,
                })
                if not result.get("ok"):
                    return self._with_runtime({
                        "status": "step_failed",
                        "elapsed_s": round(time.time() - started, 1),
                        "failed_action": action.get("name"),
                        "history": self.history})
        return self._with_runtime({
            "status": "executed",
            "elapsed_s": round(time.time() - started, 1),
            "actions": len(adapter.get("actions") or []),
            "history": self.history,
            "cookies": dict(self._cookies),
            "acceptance": evaluate_acceptance(
                adapter, self.history, self.root)})

    def finalize_acceptance(self, adapter: dict, result: dict) -> dict:
        """Turn executed+failed acceptance into acceptance_failed; accepted otherwise."""
        acc = result.get("acceptance") or {}
        if acc.get("present") and not acc.get("passed"):
            result["status"] = "acceptance_failed"
        elif acc.get("present") and acc.get("passed"):
            result["status"] = "accepted"
        return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--snapshot", action="store_true")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--allow-unsandboxed", action="store_true")
    parser.add_argument("--allow-host-source", action="append", default=None,
                        help="extra allowed absolute prefix for copy_host_file")
    parser.add_argument("--heal-placeholders", action="store_true",
                        help="restore symlinks stored as small text placeholders")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="per-step timeout (wait_port defaults to this)")
    parser.add_argument("--result", default="")
    args = parser.parse_args(argv)
    adapter = json.loads(Path(args.adapter).read_text(encoding="utf-8-sig"))
    allowed_prefixes = tuple(["/usr/bin/qemu-"] + list(args.allow_host_source or []))
    warnings = AdapterExecutor(
        args.rootfs, timeout=args.timeout,
        allowed_host_source_prefixes=allowed_prefixes).preflight(adapter)
    if warnings:
        result = {"status": "preflight_failed", "warnings": warnings}
        text = json.dumps(result, ensure_ascii=False, indent=2)
        if args.result:
            Path(args.result).write_text(text, encoding="utf-8")
        print(text[-2000:])
        return 1
    if args.preflight:
        result = {"status": "preflight_ok", "warnings": []}
        text = json.dumps(result, ensure_ascii=False, indent=2)
        if args.result:
            Path(args.result).write_text(text, encoding="utf-8")
        print(text[-2000:])
        return 0
    snap = DirectorySnapshot(args.rootfs) if args.snapshot else None
    if not args.snapshot and not args.allow_unsandboxed:
        mutating = {"mkdir", "symlink", "symlink_glob", "copy_file", "copy_tree",
                    "patch_file",
                    "copy_host_file", "write_text", "chroot_exec",
                    "start_process"}
        used = {s.get("kind") for a in adapter.get("actions", [])
                for s in a.get("steps", [])}
        if used & mutating:
            result = {"status": "policy_blocked",
                      "warnings": ["mutating adapter requires --snapshot or "
                                   "--allow-unsandboxed"]}
            text = json.dumps(result, ensure_ascii=False, indent=2)
            if args.result:
                Path(args.result).write_text(text, encoding="utf-8")
            print(text)
            return 1
    shm_before = sysv_shm_ids() if snap else set()
    if snap:
        snap.create()
        if args.heal_placeholders:
            healed = heal_placeholder_symlinks(args.rootfs)
            if healed:
                print(f"[adapter_executor] healed {len(healed)} placeholder symlinks")
    runtime_env.ensure_proc_mounts(args.rootfs, log=print)
    exe = AdapterExecutor(
        args.rootfs, timeout=args.timeout,
        allowed_host_source_prefixes=allowed_prefixes)
    try:
        result = exe.run(adapter)
    except BaseException:
        exe.terminate_children()
        exe.cleanup_interfaces()
        runtime_env.release_proc_mounts(args.rootfs, log=print)
        if snap:
            cleanup_new_sysv_shm(shm_before)
            snap.restore()
        raise
    result = exe.finalize_acceptance(adapter, result)
    success = result["status"] in {"executed", "accepted"}
    if not success:
        exe.terminate_children()
        exe.cleanup_interfaces()
        result["process_tails"] = exe.process_tails()
        result["cleaned_shm"] = cleanup_new_sysv_shm(shm_before)
        runtime_env.release_proc_mounts(args.rootfs, log=print)
        if snap:
            snap.restore()
            result["rolled_back"] = True
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-2000:])
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

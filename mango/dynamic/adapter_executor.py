"""Execute the minimal adapter step kinds on a clean rootfs copy.

This is intentionally a small, guarded executor for Hybrid Discovery drafts.
All target paths are chroot-style; symlinks are resolved inside the rootfs
(never against the host root).  A snapshot is taken by the caller/CLI, and a
failed run can be restored.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from mango.dynamic.runtime_agent import DirectorySnapshot


class AdapterStepError(RuntimeError):
    pass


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
    SUPPORTED = {"mkdir", "symlink", "symlink_glob", "copy_file", "copy_host_file", "write_text",
                 "chroot_exec", "start_process", "wait_port", "http_request"}

    def __init__(self, rootfs, *, timeout=10, http_host="127.0.0.1",
                 http_port=80):
        self.root = Path(rootfs).resolve()
        self.timeout = timeout
        self.http_host = http_host
        self.http_port = http_port
        self.history = []
        self._processes = []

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
                elif kind == "copy_host_file":
                    src = args.get("src")
                    if not src or not Path(src).is_file():
                        warnings.append(f"{where}: host copy source does not exist: {src}")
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
        path = resolve_in_rootfs(self.root, args["path"])
        removed = []
        probe = path
        while probe != self.root:
            if probe.exists() and not probe.is_dir():
                if probe.is_file() and probe.stat().st_size == 0:
                    probe.unlink()
                    removed.append(str(probe.relative_to(self.root)))
                    break
                raise AdapterStepError(
                    f"path component is a non-directory file: {probe}")
            probe = probe.parent
        path.mkdir(parents=True, exist_ok=True)
        return {"ok": True, "path": str(args["path"]),
                **({"removed_empty_files": removed} if removed else {})}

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

    def step_copy_host_file(self, args):
        src = Path(args["src"]).resolve()
        if not src.is_file():
            raise AdapterStepError(f"host source not a file: {args['src']}")
        dst = resolve_in_rootfs(self.root, args["dst"])
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return {"ok": True, "src": args["src"], "dst": args["dst"]}

    def step_write_text(self, args):
        path = resolve_in_rootfs(self.root, args["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(args.get("text", "")), encoding="utf-8")
        return {"ok": True, "path": args["path"], "bytes": path.stat().st_size}

    def _qemu_args(self, argv):
        candidates = sorted(self.root.glob("qemu-*-static"))
        if not candidates:
            raise AdapterStepError("qemu-*-static missing in rootfs")
        qemu = candidates[0]
        return ["chroot", str(self.root), "/" + qemu.name, *argv]

    def step_chroot_exec(self, args):
        argv = args.get("argv") or []
        env = dict(os.environ)
        env.update({str(k): str(v) for k, v in (args.get("env") or {}).items()})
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
        env.update({str(k): str(v) for k, v in (args.get("env") or {}).items()})
        proc = subprocess.Popen(
            self._qemu_args(argv), stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True, env=env)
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
            if proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), 15)
                except (ProcessLookupError, PermissionError, OSError):
                    proc.terminate()
        for item in self._processes:
            proc = item["proc"]
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

    def process_tails(self) -> list[dict]:
        tails = []
        for item in self._processes:
            proc = item["proc"]
            try:
                text = Path(item["log"]).read_text(errors="replace")[-800:]
            except OSError:
                text = ""
            tails.append({"pid": proc.pid, "returncode": proc.poll(),
                          "output": text})
        return tails

    def step_wait_port(self, args):
        port = int(args.get("port", self.http_port))
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                with socket.create_connection((self.http_host, port), timeout=1):
                    return {"ok": True, "port": port}
            except OSError:
                time.sleep(0.2)
        return {"ok": False, "port": port, "error": "port timed out"}

    def step_http_request(self, args):
        port = int(args.get("port", self.http_port))
        conn = http.client.HTTPConnection(self.http_host, port, timeout=self.timeout)
        try:
            headers = dict(args.get("headers") or {})
            if args.get("auth"):
                headers["Authorization"] = args["auth"]
            body = args.get("body")
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            conn.request(args.get("method", "GET"), args.get("path", "/"),
                         body=body, headers=headers)
            reply = conn.getresponse()
            data = reply.read(2000)
            return {"ok": 200 <= reply.status < 500, "status": reply.status,
                    "body": data.decode(errors="replace")[:1000]}
        finally:
            conn.close()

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
                    return {"status": "step_failed",
                            "elapsed_s": round(time.time() - started, 1),
                            "failed_action": action.get("name"),
                            "history": self.history}
                self.history.append({
                    "action_index": ai, "action": action.get("name"),
                    "step_index": si, "step": step, "result": result,
                })
                if not result.get("ok"):
                    return {"status": "step_failed",
                            "elapsed_s": round(time.time() - started, 1),
                            "failed_action": action.get("name"),
                            "history": self.history}
        return {"status": "executed", "elapsed_s": round(time.time() - started, 1),
                "actions": len(adapter.get("actions") or []),
                "history": self.history}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--snapshot", action="store_true")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--result", default="")
    args = parser.parse_args(argv)
    adapter = json.loads(Path(args.adapter).read_text(encoding="utf-8-sig"))
    if args.preflight:
        warnings = AdapterExecutor(args.rootfs).preflight(adapter)
        result = {"status": "preflight_failed" if warnings else "preflight_ok",
                  "warnings": warnings}
        text = json.dumps(result, ensure_ascii=False, indent=2)
        if args.result:
            Path(args.result).write_text(text, encoding="utf-8")
        print(text[-2000:])
        return 1 if warnings else 0
    snap = DirectorySnapshot(args.rootfs) if args.snapshot else None
    if snap:
        snap.create()
    exe = AdapterExecutor(args.rootfs)
    try:
        result = exe.run(adapter)
    except BaseException:
        exe.terminate_children()
        if snap:
            snap.restore()
        raise
    if snap and result["status"] != "executed":
        exe.terminate_children()
        result["process_tails"] = exe.process_tails()
        snap.restore()
        result["rolled_back"] = True
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-2000:])
    return 0 if result["status"] == "executed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

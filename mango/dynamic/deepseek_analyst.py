"""DeepSeek Analyst: tool-loop runtime diagnosis for firmware rootfs images.

This is the productionisable version of the earlier ``runs/deepseek_analyst_*``
prototypes.  It gives the DeepSeek API two tools:

* ``shell``            -- run a diagnostic shell command (default: local bash)
* ``submit_adapter``   -- execute a full adapter against a rootfs snapshot

The loop adds deterministic, target-agnostic recovery so the model does not have
to re-discover the same low-level facts every time:

* a failed ``http_request`` that crashes the daemon is retried against a small
  set of generic web entry points (``/login.cgi``, ``/index.asp``, ...),
* a ``/dev/nvram: No such file or directory`` style error causes an empty
  ``/dev/nvram`` file to be added,
* a ``wait_port`` timeout raises the wait timeout to ``fallback_timeout``.

``attempt_fn`` and ``shell_fn`` are injectable so the same engine runs locally
(``AdapterExecutor``) or against a remote VM/SSH sandbox.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import shlex
import subprocess
import time
from pathlib import Path

from mango.dynamic.adapter_executor import (
    AdapterExecutor, cleanup_new_sysv_shm, sysv_shm_ids,
)
from mango.dynamic.discovery_agent import validate_adapter
from mango.dynamic.analyst_roles import diagnose_fault
from mango.dynamic.runtime_agent import DirectorySnapshot, extract_json_object
from mango.dynamic.runtime_blockers import extract_runtime_blockers
from mango.dynamic.runtime_interventions import (
    intervention_ids_for_auto_reason, prompt_digest,
)

DEFAULT_ACCEPTANCE = [{"kind": "http_status", "status": 200}]

FALLBACK_PATHS = (
    "/login.cgi", "/index.asp", "/login.asp", "/index.html",
    "/Main_Login.asp",
)

SYSTEM_PROMPT = (
    "You are a firmware runtime debugging agent. Goal: make the supplied adapter "
    "reach HTTP 200 acceptance on a fresh rootfs. You may inspect the host and the "
    "rootfs. Reply with EXACTLY ONE JSON object per turn, no prose, no markdown:\n"
    '1) {"tool":"shell","command":"<bash>"} -- runs a diagnostic command and '
    "returns exit code and output.\n"
    '2) {"tool":"submit_adapter","adapter":{...}} -- executes the full adapter '
    "against a snapshot and returns the compressed result.\n"
    "GENERIC DEBUG PLAYBOOK:\n"
    "1. First submit the supplied adapter unchanged to reproduce its real failure "
    "unless the supplied failure is already clear. Read the exact stderr/last_history.\n"
    "2. If an error names a missing file/path, create that path or the required file "
    "and resubmit.\n"
    "3. If a daemon exits without listening, use strace -f -o /tmp/x.strace chroot "
    "ROOTFS /qemu-arm-static /usr/sbin/httpd (adjust binary path) and read the tail, "
    "looking for ENOENT, exit_group, or failing writes.\n"
    "4. wait_port accepts an optional timeout argument in seconds (default 10). "
    "Slow qemu daemons may need 30-60 seconds.\n"
    "5. If an HTTP request fails, inspect the webroot and endpoint logic with your "
    "tools. The executor may try generic alternative endpoints automatically after "
    "a fatal request failure; read the returned result.\n"
    "6. If certificate/config generation fails, create a minimal valid certificate/key "
    "or fix the config file; the error text usually names the missing file.\n"
    "7. Keep shell output targeted (stat, ls -la, head, tail, grep -m); avoid dumping "
    "hundreds of strings and do not re-read the same file.\n"
    "8. Use at most 3 shell calls between adapter submissions. After each submission "
    "read the result and change at least one thing the failure names. Do not resubmit "
    "the same failed adapter unchanged.\n"
    "Allowed step kinds: mkdir{path}, symlink{link,target}, symlink_glob{glob,dest_dir}, "
    "copy_file{src,dst}, copy_tree{src,dst}, copy_host_file{src,dst}, "
    "patch_file{path,offset,hex}, write_text{path,text}, chroot_exec{argv,env?}, "
    "start_process{argv,env?,cwd?}, wait_port{port,host?,timeout?}, wait_path{path,timeout?}, "
    "http_request{method,path,port?,host?,headers,body,auth}, "
    "ensure_dummy_interface{name,cidr}. Acceptance is HTTP 200 via http_request. The "
    "executor auto-prepends the matching qemu binary for start_process/chroot_exec.\n"
    "GREENHOUSE-DERIVED ROADBLOCK -> INTERVENTION DIGEST "
    "(roadblock|mode|step_kinds|support):\n" +
    prompt_digest(include_gaps=False)
)


def compact_result(d: dict) -> dict:
    """Reduce an adapter_executor result to what the model needs to see."""
    hist = d.get("history") or []
    last = hist[-1] if hist else {}
    step = last.get("step") or {}
    args = step.get("args") or {}
    last_compact = {
        "action": last.get("action"),
        "kind": step.get("kind"),
        "args": json.dumps(args, ensure_ascii=False)[:600],
        "result": json.dumps(last.get("result"), ensure_ascii=False)[:600],
        "error": last.get("error"),
    }
    tails = []
    for t in (d.get("process_tails") or [])[-2:]:
        tails.append({"pid": t.get("pid"), "rc": t.get("returncode"),
                      "output": (t.get("output") or "")[-1500:]})
    return {
        "status": d.get("status"),
        "failed_action": d.get("failed_action"),
        "warnings": (d.get("warnings") or [])[:6],
        "acceptance": d.get("acceptance"),
        "last_history": last_compact,
        "tails": tails,
        "blockers": extract_runtime_blockers(d),
        "diagnosis": diagnose_fault(d),
    }


def _failure_text(d: dict) -> str:
    hist = d.get("history") or []
    return json.dumps(hist[-1], ensure_ascii=False) if hist else json.dumps(d, ensure_ascii=False)


def _auto_repair(adapter: dict, d: dict):
    """Return ``(mutated_adapter, reason)`` or ``(None, None)`` for one obvious fix."""
    text = _failure_text(d)
    if "/dev/nvram: No such file or directory" in text:
        a = copy.deepcopy(adapter)
        hist = d.get("history") or []
        last = hist[-1] if hist else {}
        action_name = last.get("action")
        step_index = int(last.get("step_index") or 0)
        inserted = False
        for act in a.get("actions", []):
            if act.get("name") == action_name:
                act.setdefault("steps", []).insert(
                    step_index, {"kind": "write_text",
                                 "args": {"path": "dev/nvram", "text": ""}})
                inserted = True
                break
        if not inserted:
            a.setdefault("actions", []).insert(0, {
                "name": "ensure_devices",
                "steps": [{"kind": "write_text",
                           "args": {"path": "dev/nvram", "text": ""}}],
            })
        for act in a.get("actions", []):
            if any(s.get("kind") == "mkdir"
                   and (s.get("args") or {}).get("path") == "tmp/var"
                   for s in act.get("steps", [])):
                existing = json.dumps(act, ensure_ascii=False)
                for path in ("tmp/var/run", "tmp/var/log"):
                    if path not in existing:
                        act.setdefault("steps", []).append(
                            {"kind": "mkdir", "args": {"path": path}})
                break
        return a, "add_empty_dev_nvram"
    hist = d.get("history") or []
    last = hist[-1] if hist else {}
    waits = [s for act in adapter.get("actions", [])
             for s in act.get("steps", []) if s.get("kind") == "wait_port"]
    if (last.get("step") or {}).get("kind") == "wait_port" \
            and "timed out" in json.dumps(last.get("result")) \
            and any((s.get("args", {}).get("timeout") or 0) < 40 for s in waits):
        a = copy.deepcopy(adapter)
        for act in a.get("actions", []):
            for s in act.get("steps", []):
                if s.get("kind") == "wait_port":
                    cur = (s.setdefault("args", {}).get("timeout") or 0)
                    s["args"]["timeout"] = max(cur, 40)
        return a, "raise_wait_port_timeout_40"
    return None, None


def _http_remote_disconnect(d: dict) -> bool:
    if d.get("status") != "step_failed":
        return False
    hist = d.get("history") or []
    last = hist[-1] if hist else {}
    step = last.get("step") or {}
    if step.get("kind") != "http_request":
        return False
    return "RemoteDisconnected" in (last.get("error") or "")


def local_attempt_factory(rootfs):
    """Build an ``attempt_fn`` that runs the adapter locally with a snapshot."""
    root = Path(rootfs).resolve()

    def attempt(adapter: dict) -> dict:
        exe = AdapterExecutor(root)
        warnings = exe.preflight(adapter)
        if warnings:
            return {"status": "preflight_failed", "warnings": warnings,
                    "history": []}
        snap = DirectorySnapshot(root)
        shm_before = sysv_shm_ids()
        snap.create()
        try:
            result = exe.run(adapter)
            result = exe.finalize_acceptance(adapter, result)
        except BaseException:
            exe.terminate_children()
            exe.cleanup_interfaces()
            cleanup_new_sysv_shm(shm_before)
            snap.restore()
            raise
        if result.get("status") not in ("accepted", "executed"):
            exe.terminate_children()
            exe.cleanup_interfaces()
            result["process_tails"] = exe.process_tails()
            result["cleaned_shm"] = cleanup_new_sysv_shm(shm_before)
            snap.restore()
            result["rolled_back"] = True
        elif result.get("status") == "executed":
            result["status"] = "acceptance_missing"
            exe.terminate_children()
            exe.cleanup_interfaces()
            result["cleaned_shm"] = cleanup_new_sysv_shm(shm_before)
            snap.restore()
            result["rolled_back"] = True
        return result

    return attempt


def local_shell_factory(command_prefix: str | None = None):
    """Build a ``shell_fn`` that runs commands via a local shell."""
    prefix = command_prefix or ("bash -c" if os.name == "posix" else None)

    def shell(command: str) -> dict:
        if not prefix:
            raise RuntimeError("no local shell available; pass command_prefix")
        cmd = prefix.split() + [command]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=70)
        except subprocess.TimeoutExpired:
            return {"exit_code": 124, "stdout": "", "stderr": "shell timed out (70s)"}
        text = proc.stdout + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
        if len(text) > 7000:
            text = text[:3000] + "\n...[truncated]...\n" + text[-3000:]
        return {"exit_code": proc.returncode, "stdout": text}

    return shell


class DeepSeekAnalyst:
    """Budgeted tool loop that drives DeepSeek to an accepted runtime adapter."""

    def __init__(self, rootfs, config, initial_adapter, chat, *,
                 attempt_fn=None, shell_fn=None, acceptance=None,
                 max_rounds=30, max_tokens=3500, temperature=0.25,
                 max_shells_between_submits=4, initial_failure=None, log=None,
                 compact_chars=0):
        p = Path(rootfs)
        # On a Windows host a remote POSIX path (/home/...) is not local;
        # resolve() would turn it into D:\\home\\... and confuse the model.
        self.rootfs = p.resolve() if p.exists() else p
        self.config = config
        self.initial_adapter = initial_adapter
        self.chat = chat
        self.attempt_fn = attempt_fn or local_attempt_factory(self.rootfs)
        self.shell_fn = shell_fn or local_shell_factory()
        self.acceptance = acceptance if acceptance is not None else DEFAULT_ACCEPTANCE
        self.max_rounds = max_rounds
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.max_shells_between_submits = max_shells_between_submits
        self.initial_failure = initial_failure or {}
        self.log = log or (lambda *a, **k: None)
        self.compact_chars = int(compact_chars or 0)
        self.compactions: list[dict] = []
        self.messages: list[dict] = []
        self.events: list[dict] = []

    def _run(self, adapter: dict) -> dict:
        a = dict(adapter)
        if self.acceptance is not None:
            a["acceptance"] = copy.deepcopy(self.acceptance)
        return self.attempt_fn(a)

    def _endpoint_fallback(self, adapter: dict, result: dict):
        old_path = ""
        for act in adapter.get("actions", []):
            for s in act.get("steps", []):
                if s.get("kind") == "http_request":
                    old_path = (s.get("args") or {}).get("path") or ""
        tried = []
        for path in FALLBACK_PATHS:
            if path == old_path:
                continue
            a2 = copy.deepcopy(adapter)
            changed = False
            for act in a2.get("actions", []):
                for s in act.get("steps", []):
                    if s.get("kind") == "http_request":
                        s.setdefault("args", {})["path"] = path
                        changed = True
            if not changed:
                break
            res = self._run(a2)
            tried.append(path)
            if res.get("status") == "accepted":
                return res, f"endpoint_fallback {old_path or '/'} -> {path}"
        return result, (f"endpoint_fallback_tried {tried}" if tried else None)

    @staticmethod
    def _with_http_path(adapter: dict, path: str) -> dict:
        a = copy.deepcopy(adapter)
        for act in a.get("actions", []):
            for s in act.get("steps", []):
                if s.get("kind") == "http_request":
                    s.setdefault("args", {})["path"] = path
        return a

    def _auto_qemu_repair(self, adapter: dict, result: dict):
        """When a chroot/start step says qemu static is missing, infer the
        architecture from the ELF machine and inject the matching host copy."""
        warnings = result.get("warnings") or []
        for w in warnings:
            text = w if isinstance(w, str) else json.dumps(w, ensure_ascii=False)
            if "executable does not exist" in text and "qemu" in text:
                m = re.search(r"executable does not exist:\s*([^\s'\"]+)", text)
                if m:
                    qemu_path = m.group(1)
                    a = copy.deepcopy(adapter)
                    changed = False
                    for act in a.get("actions", []):
                        for s in act.get("steps", []):
                            if s.get("kind") not in ("chroot_exec", "start_process"):
                                continue
                            argv = (s.get("args") or {}).get("argv") or []
                            if argv and str(argv[0]) == qemu_path:
                                del argv[0]
                                changed = True
                    if changed:
                        return a, f"strip_qemu_argv_{Path(qemu_path).name}"
            if "executable does not exist" in text and "qemu" not in text:
                m = re.search(r"executable does not exist:\s*([^\s'\"]+)", text)
                if m:
                    missing = m.group(1)
                    base = Path(missing).name
                    root = str(self.rootfs).replace("\\", "/").rstrip("/")
                    found = self.shell_fn(
                        f"find {shlex.quote(root)} -maxdepth 5 -name "
                        f"{shlex.quote(base)} -print 2>/dev/null | head -5")
                    cand = None
                    for line in str((found or {}).get("stdout") or "").splitlines():
                        line = line.strip()
                        if line.startswith(root + "/"):
                            cand = "/" + line[len(root):].lstrip("/")
                            break
                    if cand and cand != missing:
                        a = copy.deepcopy(adapter)
                        changed = False
                        for act in a.get("actions", []):
                            for s in act.get("steps", []):
                                if s.get("kind") in ("chroot_exec", "start_process"):
                                    argv = (s.get("args") or {}).get("argv") or []
                                    if argv and argv[0] == missing:
                                        argv[0] = cand
                                        changed = True
                        if changed:
                            return a, f"resolve_executable_{base}_to_{cand}"
            if "host copy source does not exist" not in text or "qemu-" not in text:
                continue
            m = re.search(r"host copy source does not exist:\s*([^\s'\"]+)", text)
            if not m:
                continue
            base = Path(m.group(1)).name
            if not base.startswith("qemu-"):
                continue
            exists = self.shell_fn(f"test -e {shlex.quote('/usr/bin/' + base)} && echo YES")
            if "YES" not in str((exists or {}).get("stdout") or ""):
                continue
            a = copy.deepcopy(adapter)
            changed = False
            for act in a.get("actions", []):
                for s in act.get("steps", []):
                    args = s.get("args") or {}
                    if s.get("kind") == "copy_host_file" \
                            and Path(str(args.get("src") or "")).name == base:
                        args["src"] = "/usr/bin/" + base
                        changed = True
            if changed:
                return a, f"absolute_qemu_source_{base}"
        hist = result.get("history") or []
        last = hist[-1] if hist else {}
        err = last.get("error") or ""
        if "qemu-*-static missing in rootfs" not in err:
            return None, None
        step = last.get("step") or {}
        argv = (step.get("args") or {}).get("argv") or []
        if not argv:
            return None, None
        binary = str(argv[0]).lstrip("/")
        root = str(self.rootfs).replace("\\", "/").rstrip("/")
        target = root + "/" + binary
        script = (
            "import json;d=open(" + repr(target) + ",'rb').read(20);"
            "print(json.dumps({'machine': int.from_bytes(d[18:20], "
            "'big' if d[5] == 2 else 'little'), 'big': d[5] == 2}))"
        )
        import base64
        b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
        shell = self.shell_fn(f"echo {b64} | base64 -d | python3 -")
        out = (shell or {}).get("stdout") or ""
        try:
            info = json.loads(out.strip().splitlines()[-1])
        except Exception:
            return None, None
        arch = {183: "aarch64", 40: "arm", 62: "x86_64", 3: "i386",
                8: "mips" if info.get("big") else "mipsel"}.get(info.get("machine"))
        if not arch:
            return None, None
        a = copy.deepcopy(adapter)
        a.setdefault("actions", []).insert(0, {
            "name": "auto_install_qemu",
            "steps": [{"kind": "copy_host_file", "args": {
                "src": f"/usr/bin/qemu-{arch}-static",
                "dst": f"/qemu-{arch}-static"}}],
        })
        return a, f"auto_copy_qemu_{arch}"

    def _auto_xmldb_repair(self, adapter: dict, result: dict):
        """D-Link style xmldbc needs the xmldb daemon + socket first."""
        hist = result.get("history") or []
        last = hist[-1] if hist else {}
        step = last.get("step") or {}
        if step.get("kind") != "chroot_exec":
            return None, None
        argv = (step.get("args") or {}).get("argv") or []
        if "xmldbc" not in " ".join(map(str, argv)):
            return None, None
        if "xmldb_sock" in json.dumps(adapter):
            return None, None
        root = str(self.rootfs).replace("\\", "/").rstrip("/")
        xmldb = root + "/usr/sbin/xmldb"
        exists = self.shell_fn(f"test -x {shlex.quote(xmldb)} && echo YES")
        if "YES" not in str((exists or {}).get("stdout") or ""):
            return None, None
        out = self.shell_fn(f"cat {shlex.quote(root + '/etc/config/image_sign')}")
        sign = str((out or {}).get("stdout") or "").strip().splitlines()
        sign = sign[0].strip() if sign else ""
        if sign:
            argv = ["/usr/sbin/xmldb", "-d", "-n", sign, "-t"]
        else:
            argv = ["/bin/sh", "-c", "/usr/sbin/xmldb -d -n $(cat /etc/config/image_sign) -t"]
        actions = adapter.get("actions", [])
        idx = next((i for i, act in enumerate(actions)
                    if any(s.get("kind") == "chroot_exec" and "xmldbc" in
                           " ".join(map(str, (s.get("args") or {}).get("argv") or []))
                           for s in act.get("steps", []))), None)
        if idx is None:
            return None, None
        a = copy.deepcopy(adapter)
        a["actions"].insert(idx, {"name": "auto_start_xmldb", "steps": [
            {"kind": "mkdir", "args": {"path": "/var/servd"}},
            {"kind": "start_process", "args": {"argv": argv}},
            {"kind": "wait_path",
             "args": {"path": "/var/run/xmldb_sock", "timeout": 20}},
            {"kind": "ensure_dummy_interface",
             "args": {"name": "br0", "cidr": "192.168.0.1/24"}},
        ]})
        for act in a["actions"]:
            for s in act.get("steps", []):
                if s.get("kind") in ("wait_port", "http_request"):
                    args = s.setdefault("args", {})
                    if args.get("host") in (None, "", "127.0.0.1", "localhost"):
                        args["host"] = "192.168.0.1"
        return a, "auto_start_xmldb_with_image_sign"

    def _auto_learned_profile_repair(self, adapter: dict, result: dict):
        """Match a learned runtime profile against rootfs paths, then apply its
        template actions.  This is existing target-agnostic harness evidence,
        not a prompt hint."""
        if result.get("status") not in ("step_failed", "acceptance_failed"):
            return None, None
        try:
            profiles = json.loads((Path(__file__).with_name(
                "runtime_profiles_learned.json")).read_text(encoding="utf-8"))
        except Exception:
            return None, None
        root = str(self.rootfs).replace("\\", "/").rstrip("/")
        for prof in profiles:
            sig = prof.get("signature") or []
            tmpl = prof.get("template_actions") or []
            if not sig or not tmpl:
                continue
            checks = "; ".join(
                f"test -e {shlex.quote(root + '/' + str(p).lstrip('/'))} && echo {shlex.quote(str(p))}"
                for p in sig)
            res = self.shell_fn(checks)
            found = set(str((res or {}).get("stdout") or "").splitlines())
            if not set(sig).issubset(found):
                continue
            if any("cfm_socket" in json.dumps(s) for act in adapter.get("actions", [])
                   for s in act.get("steps", [])):
                continue
            a = copy.deepcopy(adapter)
            a["actions"] = copy.deepcopy(tmpl)
            return a, f"learned_profile:{prof.get('id')}"
        return None, None

    def _auto_openssl_conf_repair(self, adapter: dict, result: dict):
        """ASUS-style httpd waits for openssl.cnf to generate its cert."""
        hist = result.get("history") or []
        last = hist[-1] if hist else {}
        if (last.get("step") or {}).get("kind") != "wait_port":
            return None, None
        if "timed out" not in json.dumps(last.get("result")):
            return None, None
        if "openssl.cnf" in json.dumps(adapter):
            return None, None
        starts_httpd = False
        for act in adapter.get("actions", []):
            for s in act.get("steps", []):
                argv = (s.get("args") or {}).get("argv") or []
                if s.get("kind") == "start_process" and argv \
                        and "httpd" in str(argv[0]):
                    starts_httpd = True
        if not starts_httpd:
            return None, None
        root = str(self.rootfs).replace("\\", "/").rstrip("/")
        exists = self.shell_fn(
            f"test -e {shlex.quote(root + '/rom/etc/openssl.cnf')} && echo YES")
        if "YES" not in str((exists or {}).get("stdout") or ""):
            return None, None
        a = copy.deepcopy(adapter)
        idx = next((i for i, act in enumerate(a.get("actions", []))
                    if any(s.get("kind") == "start_process"
                           and "httpd" in str(((s.get("args") or {}).get("argv") or [""])[0])
                           for s in act.get("steps", []))), None)
        if idx is None:
            return None, None
        a["actions"].insert(idx, {"name": "auto_install_openssl_conf", "steps": [
            {"kind": "copy_file",
             "args": {"src": "rom/etc/openssl.cnf", "dst": "tmp/etc/openssl.cnf"}}]})
        return a, "auto_copy_openssl_cnf"

    def _auto_dir615_repair(self, adapter: dict, result: dict):
        """D-Link style daemon start: fix a 'var' placeholder and convert a
        blocking chroot_exec into start_process."""
        hist = result.get("history") or []
        last = hist[-1] if hist else {}
        step = last.get("step") or {}
        if step.get("kind") != "chroot_exec":
            return None, None
        err = str(last.get("error") or "")
        res = json.dumps(last.get("result"), ensure_ascii=False)
        if "Not a directory" in res and "httpd.pid" in res:
            root = str(self.rootfs).replace("\\", "/").rstrip("/")
            self.shell_fn(
                f"rm -f {shlex.quote(root + '/var')} && "
                f"mkdir -p {shlex.quote(root + '/var/run')} "
                f"{shlex.quote(root + '/var/log')} {shlex.quote(root + '/var/etc')} "
                f"{shlex.quote(root + '/var/tmp')} {shlex.quote(root + '/var/misc')}")
            return copy.deepcopy(adapter), "repair_var_as_directory"
        if "TimeoutExpired" in err:
            a = copy.deepcopy(adapter)
            name = last.get("action")
            idx = int(last.get("step_index") or 0)
            for act in a.get("actions", []):
                if act.get("name") == name and len(act.get("steps", [])) > idx:
                    old = act["steps"][idx]
                    args = dict(old.get("args") or {})
                    args.pop("stdout_to", None)
                    act["steps"][idx] = {"kind": "start_process", "args": args}
                    return a, "convert_chroot_exec_to_start_process"
        return None, None

    def _execute(self, adapter: dict):
        result = self._run(adapter)
        notes: list[str] = []
        current = adapter
        if _http_remote_disconnect(result):
            result, note = self._endpoint_fallback(adapter, result)
            if note:
                notes.append(note)
                if result.get("status") == "accepted" and " -> " in note:
                    current = self._with_http_path(adapter, note.split(" -> ")[-1].strip())
        seen_reasons = set()
        for _ in range(8):
            repaired, reason = _auto_repair(current, result)
            if not repaired:
                repaired, reason = self._auto_qemu_repair(current, result)
            if not repaired:
                repaired, reason = self._auto_xmldb_repair(current, result)
            if not repaired:
                repaired, reason = self._auto_openssl_conf_repair(current, result)
            if not repaired:
                repaired, reason = self._auto_dir615_repair(current, result)
            if not repaired:
                repaired, reason = self._auto_learned_profile_repair(current, result)
            if not repaired or reason in seen_reasons:
                break
            seen_reasons.add(reason)
            result = self._run(repaired)
            notes.append(reason)
            current = repaired
            if _http_remote_disconnect(result):
                result, note = self._endpoint_fallback(current, result)
                if note:
                    notes.append(note)
            if result.get("status") == "accepted":
                break
        return result, notes, current

    def _usage(self):
        try:
            return self.chat.usage_summary()
        except Exception:
            return {}

    def _compact_context(self, turn: int, shells_since_submit: int = 0):
        subs = [e for e in self.events if e.get("tool") == "submit_adapter"]
        attempts = []
        for e in subs[-3:]:
            res = e.get("result") or {}
            hist = res.get("history") or []
            last = hist[-1] if hist else {}
            step = last.get("step") or {}
            attempts.append({
                "turn": e.get("turn"), "status": res.get("status"),
                "failed_action": res.get("failed_action"),
                "error": last.get("error"), "step_kind": step.get("kind"),
                "step_args": json.dumps(step.get("args"), ensure_ascii=False)[:500]
                if step.get("args") else None,
                "auto_notes": e.get("auto_notes"),
            })
        current = subs[-1].get("adapter") if subs else self.initial_adapter
        last_tool = None
        if self.events:
            e = self.events[-1]
            if e.get("tool") == "shell":
                r = e.get("result") or {}
                last_tool = {"tool": "shell", "command": e.get("command"),
                             "exit_code": r.get("exit_code"),
                             "stdout": str(r.get("stdout") or "")[:3000]}
            elif e.get("tool") in ("shell_blocked", "shell_duplicate"):
                last_tool = {"tool": e.get("tool"), "command": e.get("command"),
                             "note": "this shell call was rejected; submit an adapter"}
            elif e.get("tool") == "submit_adapter":
                last_tool = {"tool": "submit_adapter",
                             "result": compact_result(e.get("result") or {})}
        recent_shell = [str(e.get("command") or "")[:200]
                        for e in self.events if e.get("tool") == "shell"][-6:]
        state = {
            "rootfs": str(self.rootfs),
            "current_adapter": current,
            "recent_attempts": attempts,
            "last_tool_result": last_tool,
            "recent_shell_commands": recent_shell,
            "shells_since_submit": shells_since_submit,
            "note": "Earlier context was auto-compacted. Continue from this state; "
                    "use shell or submit_adapter." + (
                        " Shell is BLOCKED until you submit an adapter."
                        if shells_since_submit >= self.max_shells_between_submits
                        else ""),
        }
        before = len(json.dumps(self.messages, ensure_ascii=False))
        self.messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(state, ensure_ascii=False)},
        ]
        after = len(json.dumps(self.messages, ensure_ascii=False))
        self.compactions.append({"turn": turn, "before_chars": before,
                                 "after_chars": after})

    def run(self) -> dict:
        started = time.time()
        self.messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps({
                "rootfs": str(self.rootfs),
                "initial_adapter": self.initial_adapter,
                "initial_failure": self.initial_failure,
                "note": "Return exactly one JSON tool object per turn.",
            }, ensure_ascii=False)},
        ]
        self.events = []
        self.compactions = []
        shells_since_submit = 0
        seen_commands: set[str] = set()
        for turn in range(self.max_rounds):
            if (self.compact_chars
                    and len(json.dumps(self.messages, ensure_ascii=False))
                    > self.compact_chars):
                self._compact_context(turn, shells_since_submit)
            try:
                text = self.chat(self.config, self.messages,
                                 max_tokens=self.max_tokens,
                                 temperature=self.temperature)
            except Exception as exc:
                self.events.append({"turn": turn, "error": str(exc)})
                if "truncated" in str(exc):
                    self.messages.append({
                        "role": "user",
                        "content": "Your last reply was cut off. Reply again with "
                                   "one SHORTER JSON object."})
                    continue
                break
            self.messages.append({"role": "assistant", "content": text})
            try:
                obj = extract_json_object(text)
            except Exception:
                obj = None
            if not isinstance(obj, dict) or "tool" not in obj:
                self.messages.append({"role": "user", "content":
                                      "Invalid reply. Return one JSON object with "
                                      "tool=shell|submit_adapter."})
                self.events.append({"turn": turn, "invalid_model_output": text[:1000]})
                continue
            tool = obj.get("tool")
            if tool == "shell":
                command = str(obj.get("command") or "")
                if command in seen_commands:
                    self.messages.append({"role": "user", "content":
                                          "DUPLICATE COMMAND -- not executed. Do not "
                                          "repeat it; use a different command or submit."})
                    self.events.append({"turn": turn, "tool": "shell_duplicate",
                                        "command": command})
                    continue
                if shells_since_submit >= self.max_shells_between_submits:
                    self.messages.append({"role": "user", "content":
                                          "BLOCKED: too many shell calls without "
                                          "submitting. Return submit_adapter now."})
                    self.events.append({"turn": turn, "tool": "shell_blocked",
                                        "command": command})
                    continue
                seen_commands.add(command)
                res = self.shell_fn(command)
                shells_since_submit += 1
                self.events.append({"turn": turn, "tool": "shell",
                                    "command": command, "result": res})
                msg = "TOOL RESULT: " + json.dumps(res, ensure_ascii=False)
                if shells_since_submit >= self.max_shells_between_submits:
                    msg += ("\nYou have spent %d shell calls without submitting; "
                            "submit your best adapter next." % shells_since_submit)
                self.messages.append({"role": "user", "content": msg})
            elif tool == "submit_adapter" and isinstance(obj.get("adapter"), dict):
                adapter = obj["adapter"]
                try:
                    validate_adapter(adapter)
                except Exception as exc:
                    self.messages.append({"role": "user", "content":
                                          f"Invalid adapter: {exc}"})
                    self.events.append({"turn": turn, "invalid_adapter": str(exc)})
                    continue
                shells_since_submit = 0
                result, notes, accepted_adapter = self._execute(adapter)
                auto_ids: list[str] = []
                for note in notes:
                    auto_ids.extend(intervention_ids_for_auto_reason(note))
                auto_ids = list(dict.fromkeys(auto_ids))
                self.events.append({"turn": turn, "tool": "submit_adapter",
                                    "adapter": adapter, "result": result,
                                    "auto_notes": notes,
                                    "auto_intervention_ids": auto_ids})
                if result.get("status") == "accepted":
                    return {"status": "accepted", "turns": turn + 1,
                            "elapsed_s": round(time.time() - started, 1),
                            "adapter": accepted_adapter, "events": self.events,
                            "usage": self._usage(), "compactions": self.compactions,
                            "messages": self.messages}
                compact = compact_result(result)
                if notes:
                    compact["auto_notes"] = notes
                    compact["auto_intervention_ids"] = auto_ids
                self.messages.append({"role": "user", "content":
                                      "TOOL RESULT: " + json.dumps(compact, ensure_ascii=False)})
            else:
                self.messages.append({"role": "user", "content":
                                      "Unknown/invalid tool. Use shell or submit_adapter."})
        return {"status": "budget_exhausted", "turns": len(self.events),
                "elapsed_s": round(time.time() - started, 1),
                "adapter": self.initial_adapter, "events": self.events,
                "usage": self._usage(), "compactions": self.compactions,
                "messages": self.messages}


def main(argv=None) -> int:
    from mango.dynamic.online_client import OnlineChatClient
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rootfs", required=True)
    p.add_argument("--initial-adapter", required=True)
    p.add_argument("--config", default="config.hybrid-deepseek.json")
    p.add_argument("--result", default="")
    p.add_argument("--ledger", default="")
    p.add_argument("--max-rounds", type=int, default=30)
    p.add_argument("--max-total-tokens", type=int, default=300000)
    p.add_argument("--max-tokens", type=int, default=3500)
    p.add_argument("--temperature", type=float, default=0.25)
    p.add_argument("--acceptance", default="",
                   help="JSON array of acceptance checks; default http_status 200")
    p.add_argument("--shell-prefix", default="",
                   help="override the local shell prefix (e.g. 'bash -c')")
    p.add_argument("--compact-chars", type=int, default=0,
                   help="auto-compact context when messages exceed this many chars "
                        "(0 = disabled)")
    args = p.parse_args(argv)

    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    adapter = json.loads(Path(args.initial_adapter).read_text(encoding="utf-8-sig"))
    acceptance = (json.loads(args.acceptance) if args.acceptance
                  else DEFAULT_ACCEPTANCE)
    chat = OnlineChatClient(config, max_calls=args.max_rounds,
                            max_total_tokens=args.max_total_tokens,
                            ledger_path=args.ledger or None)
    shell_fn = local_shell_factory(args.shell_prefix or None)
    analyst = DeepSeekAnalyst(
        args.rootfs, config, adapter, chat,
        acceptance=acceptance, max_rounds=args.max_rounds,
        max_tokens=args.max_tokens, temperature=args.temperature,
        shell_fn=shell_fn, compact_chars=args.compact_chars)
    result = analyst.run()
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-4000:])
    return 0 if result.get("status") == "accepted" else 1


if __name__ == "__main__":
    raise SystemExit(main())

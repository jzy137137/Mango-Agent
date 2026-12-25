"""LN1400 Runtime Agent adapter: probe + whitelisted environment-bootstrap actions.

Run on the Linux VM (inside the host where the target rootfs and qemu exist).
The local model can be reached through an SSH reverse tunnel, e.g.:

    ssh -N -R 18080:127.0.0.1:18080 vboxuser@<vm>
    python3 -m mango.dynamic.ln1400_runtime_agent \
        --rootfs /path/to/rootfs-agentclean \
        --config /path/to/config.local.7b.live.json
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from mango.dynamic.runtime_agent import (
    DirectorySnapshot, RuntimeAction, RuntimeAgent, load_model_config,
)


MIN_CONF = """server.document-root = "/www"
server.port = 8085
server.bind = "127.0.0.1"
server.follow-symlink = "enable"
server.modules = ( "mod_cgi", "mod_setenv" )
server.indexfiles = ( "index.html", "index.cgi" )
cgi.assign = ( "/JNAP/" => "", ".cgi" => "" )
server.errorlog = "/tmp/lighttpd_error.log"
accesslog.filename = "/tmp/lighttpd_access.log"
$HTTP["url"] =~ "^/JNAP" {
  setenv.add-environment = ( "JNAP_CGI_MODULES_PATH" => "/JNAP/modules/lan" )
}
"""

UNLOCK_LUA = """local c=require('libsysctxlua'); local sc=c.new()
pcall(function() sc:writelock() end)
pcall(function() sc:set_admin_account_locked(false) end)
pcall(function() sc:set_admin_auth_failed_attempts(0) end)
pcall(function() sc:set_admin_auth_delay_expiration(0) end)
pcall(function() sc:commit() end)
pcall(function() sc:readlock() end)
print(sc:is_admin_account_locked(), sc:isvalidauth('admin','admin'))
"""


class LN1400AgentAdapter:
    def __init__(self, rootfs, *, port=8085, qemu_src="/usr/bin/qemu-arm-static",
                 host="127.0.0.1", timeout=15.0):
        self.root = Path(rootfs).resolve()
        self.port = port
        self.host = host
        self.timeout = timeout
        self.qemu_src = Path(qemu_src)

    # ---------- process / file helpers ----------
    def _chroot(self, args, timeout=30, env=None):
        return subprocess.run(
            ["chroot", str(self.root), "/qemu-arm-static", *args],
            capture_output=True, text=True, timeout=timeout,
            env=env, cwd=str(self.root),
        )

    @staticmethod
    def _pid_running(token: str) -> bool:
        for entry in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                command = entry.read_bytes().decode(errors="ignore").replace("\x00", " ")
                if token in command:
                    return True
            except OSError:
                pass
        return False

    def _port_open(self) -> bool:
        try:
            with socket.create_connection((self.host, self.port), timeout=1):
                return True
        except OSError:
            return False

    def _request(self, action, body, auth=None):
        headers = {
            "Content-Type": "application/json",
            "X-JNAP-ACTION": "http://linksys.com/jnap/" + action,
        }
        if auth:
            headers["X-JNAP-Authorization"] = auth
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request("POST", "/JNAP/", body=json.dumps(body), headers=headers)
            response = conn.getresponse()
            raw = response.read(3000)
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
            except Exception:
                parsed = {"raw": raw[:200].decode(errors="replace")}
            return response.status, parsed
        finally:
            conn.close()

    # ---------- probe ----------
    def probe(self) -> dict:
        state = {
            "qemu_arm_inside": (self.root / "qemu-arm-static").is_file(),
            "tr069_jnap_libs": (self.root / "usr/sbin/tr069/libjnap_setup.so").is_symlink(),
            "runtime_dirs": all((self.root / p).is_dir() for p in (
                "tmp/var/run", "tmp/var/log", "tmp/ipa", "tmp/var/config/ipa",)) and
                (self.root / "tmp/ln1400_min.conf").is_file(),
            "syscfg_initialized": (self.root / "tmp/syscfg.shmid").exists(),
            "admin_user_set": (self.root / "tmp/.runtime-agent-admin-user-set").exists(),
            "admin_password_set": (self.root / "tmp/.runtime-agent-admin-password-set").exists(),
            "admin_unlocked": (self.root / "tmp/.runtime-agent-admin-unlocked").exists(),
            "syseventd_running": self._pid_running("/qemu-arm-static /sbin/syseventd"),
            "lighttpd_listening": self._port_open(),
            "admin_check": None,
            "stop_action_recognized": False,
            "schema_blocked": False,
            "done": False,
        }
        if state["lighttpd_listening"] and state["syseventd_running"]:
            try:
                status, reply = self._request("core/CheckAdminPassword3",
                                               {"adminPassword": "admin"})
                result = reply.get("result")
                state["admin_check"] = result
                if result == "OK":
                    status, reply = self._request(
                        "nodes/setup/StopBlinkingNodeLed",
                        {"delayTimer": ";id>/tmp/runtime_agent_probe;#"},
                        auth="Basic YWRtaW46YWRtaW4=",
                    )
                    state["stop_action_recognized"] = reply.get("result") != "_ErrorUnknownAction"
                    state["schema_blocked"] = reply.get("result") == "_ErrorInvalidInput"
                    state["stop_probe_result"] = reply.get("result")
            except Exception as exc:
                state["http_error"] = f"{type(exc).__name__}: {exc}"
        state["done"] = bool(state["admin_check"] == "OK" and state["schema_blocked"])
        return state

    # ---------- file/system actions ----------
    def install_qemu(self):
        target = self.root / "qemu-arm-static"
        if not target.exists():
            shutil.copy2(self.qemu_src, target)
            target.chmod(0o755)
        return {"ok": target.is_file()}

    def link_jnap_libs(self):
        tr069 = self.root / "usr/sbin/tr069"
        tr069.mkdir(parents=True, exist_ok=True)
        links = []
        for lib in (self.root / "lib").glob("libjnap_*.so"):
            link = tr069 / lib.name
            if not link.is_symlink():
                os.symlink("/lib/" + lib.name, link)
            links.append(lib.name)
        return {"ok": bool(links), "linked": len(links)}

    def create_runtime_dirs(self):
        for rel in ("tmp/var/run", "tmp/var/log", "tmp/var/tmp", "tmp/var/etc",
                    "tmp/var/config/ipa", "tmp/ipa"):
            (self.root / rel).mkdir(parents=True, exist_ok=True)
        (self.root / "tmp/ln1400_min.conf").write_text(MIN_CONF, encoding="utf-8")
        return {"ok": True}

    def init_syscfg(self):
        for rel in ("tmp/syscfg.shmid", "tmp/syscfg.db"):
            try:
                (self.root / rel).unlink()
            except FileNotFoundError:
                pass
        result = self._chroot(["/sbin/syscfg_create", "-f", "/etc/system_defaults"])
        return {"ok": result.returncode == 0, "returncode": result.returncode,
                "stderr": result.stderr[-500:]}

    def set_admin_user(self):
        result = self._chroot(["/sbin/syscfg", "set", "http_admin_user", "admin"])
        if result.returncode == 0:
            (self.root / "tmp/.runtime-agent-admin-user-set").write_text("1", encoding="utf-8")
        return {"ok": result.returncode == 0, "returncode": result.returncode}

    def set_admin_password(self):
        """Set the unprefixed http_admin_password used by isvalidauth().

        ``syscfg_create -f /etc/system_defaults`` creates a key displayed as
        ``$http_admin_password``; the libsysctxlua isvalidauth lookup needs the
        plain ``http_admin_password`` key.  We seed it with the same crypt hash
        from /etc/system_defaults.
        """
        defaults = (self.root / "etc/system_defaults").read_text(encoding="utf-8")
        value = None
        for line in defaults.splitlines():
            if line.startswith("$http_admin_password="):
                value = line.split("=", 1)[1].strip()
                break
        if not value:
            return {"ok": False, "error": "http_admin_password not found in system_defaults"}
        result = self._chroot(["/sbin/syscfg", "set", "http_admin_password", value])
        if result.returncode == 0:
            (self.root / "tmp/.runtime-agent-admin-password-set").write_text("1", encoding="utf-8")
        return {"ok": result.returncode == 0, "returncode": result.returncode}

    def unlock_admin(self):
        script = self.root / "tmp/ln1400_unlock.lua"
        script.write_text(UNLOCK_LUA, encoding="utf-8")
        env = dict(os.environ)
        env["LUA_PATH"] = "/usr/local/lib/lua/5.1/?.lua;;"
        env["LUA_CPATH"] = "/usr/local/lib/lua/5.1/?.so;;"
        result = self._chroot(["/usr/bin/lua", "/tmp/ln1400_unlock.lua"], env=env)
        if result.returncode == 0:
            (self.root / "tmp/.runtime-agent-admin-unlocked").write_text("1", encoding="utf-8")
        return {"ok": result.returncode == 0, "returncode": result.returncode,
                "stdout": result.stdout[-300:], "stderr": result.stderr[-300:]}

    def start_syseventd(self):
        subprocess.run(["pkill", "-f", "/qemu-arm-static /sbin/syseventd"],
                       capture_output=True)
        subprocess.run(["pkill", "-f", "/qemu-arm-static /sbin/syseventd_fork_helper"],
                       capture_output=True)
        for name in ("syseventd.pid", "syseventd_fork_helper.pid",
                     "syseventd_proxy.pid"):
            try:
                (self.root / "tmp/var/run" / name).unlink()
            except FileNotFoundError:
                pass
        log = (self.root / "tmp/runtime-agent-syseventd.log").open("wb")
        subprocess.Popen(
            ["chroot", str(self.root), "/qemu-arm-static", "/sbin/syseventd"],
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
            cwd=str(self.root), env=dict(os.environ),
        )
        for _ in range(50):
            time.sleep(0.1)
            if self._pid_running("/qemu-arm-static /sbin/syseventd"):
                return {"ok": True}
        return {"ok": self._pid_running("/qemu-arm-static /sbin/syseventd")}

    def start_lighttpd(self):
        subprocess.run(["pkill", "-f", "/qemu-arm-static /usr/sbin/lighttpd"],
                       capture_output=True)
        env = dict(os.environ)
        env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
        env["LD_LIBRARY_PATH"] = "/usr/sbin/tr069"
        log = (self.root / "tmp/runtime-agent-lighttpd.log").open("wb")
        subprocess.Popen(
            ["chroot", str(self.root), "/qemu-arm-static", "/usr/sbin/lighttpd",
             "-D", "-f", "/tmp/ln1400_min.conf"],
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
            cwd=str(self.root), env=env,
        )
        for _ in range(80):
            time.sleep(0.15)
            if self._port_open():
                return {"ok": True}
        return {"ok": False, "error": "lighttpd port did not open"}

    def actions(self):
        return [
            RuntimeAction("install_qemu",
                          "If qemu_arm_inside is false, copy /usr/bin/qemu-arm-static "
                          "into the rootfs so chroot can execute ARM binaries.",
                          self.install_qemu),
            RuntimeAction("link_jnap_libs",
                          "If tr069_jnap_libs is false, create /usr/sbin/tr069 and "
                          "symlink rootfs /lib/libjnap_*.so into it.",
                          self.link_jnap_libs),
            RuntimeAction("create_runtime_dirs",
                          "If runtime_dirs is false, create /tmp/var/{run,log,tmp,etc}, "
                          "/tmp/ipa, /tmp/var/config/ipa and write the minimal lighttpd config.",
                          self.create_runtime_dirs),
            RuntimeAction("init_syscfg",
                          "If syscfg_initialized is false, run syscfg_create from "
                          "/etc/system_defaults (must happen before starting services).",
                          self.init_syscfg),
            RuntimeAction("set_admin_user",
                          "If admin_user_set is false and syscfg is initialised, set "
                          "http_admin_user=admin.",
                          self.set_admin_user),
            RuntimeAction("set_admin_password",
                          "If admin_password_set is false and syscfg is initialised, set "
                          "the unprefixed syscfg key http_admin_password to the crypt hash "
                          "from /etc/system_defaults. isvalidauth uses this key.",
                          self.set_admin_password),
            RuntimeAction("unlock_admin",
                          "If admin_unlocked is false and syscfg is initialised, use "
                          "libsysctxlua to clear is_admin_account_locked/failed_attempts "
                          "and commit.",
                          self.unlock_admin),
            RuntimeAction("start_syseventd",
                          "If syseventd_running is false, start /sbin/syseventd in "
                          "chroot. JNAP auth needs sysevent state.",
                          self.start_syseventd),
            RuntimeAction("start_lighttpd",
                          "If lighttpd_listening is false, start the minimal lighttpd "
                          "configuration on 127.0.0.1:8085.", self.start_lighttpd),
        ]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--max-rounds", type=int, default=10)
    parser.add_argument("--port", type=int, default=8085)
    parser.add_argument("--result", default="")
    parser.add_argument("--snapshot", action="store_true",
                        help="snapshot rootfs before the run; restore on failure")
    args = parser.parse_args(argv)
    adapter = LN1400AgentAdapter(args.rootfs, port=args.port)
    config = load_model_config(args.config)
    agent = RuntimeAgent(
        config, actions=adapter.actions(), probe=adapter.probe,
        max_rounds=args.max_rounds, log=print,
    )
    snapshot = DirectorySnapshot(adapter.root) if args.snapshot else None
    if snapshot:
        print(f"[runtime-agent] snapshot -> {snapshot.create()['path']}")
    try:
        result = agent.run()
    except BaseException:
        if snapshot:
            snapshot.restore()
        raise
    if snapshot and result.get("status") != "done":
        snapshot.restore()
        result["rolled_back"] = True
        result["snapshot"] = str(snapshot.snapshot_path)
    elif snapshot:
        result["snapshot"] = str(snapshot.snapshot_path)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result.get("status") == "done" else 1


if __name__ == "__main__":
    raise SystemExit(main())

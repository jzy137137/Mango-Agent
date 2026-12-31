"""动态验证执行器（移植自 fwmap 的 dyn.py）。

输入是 Study 跑出来的 `dynamic_queue`（函数级 keep 的链），输出是一份
`dynamic.json` / `dynamic.md`，并把摘要挂回 `report.json`。

规则和 fwmap 一致，重点是"不要把没验证说成没漏洞"：

1. 先起服务、先打对照组（无害 `GET /`）；
2. 对照组崩了 -> 全部标记 `env-broken`，这一轮的结论只能是"未验证"；
3. 服务没起来 -> `no-listener`，同样不是 `no-crash`；
4. 只有 `crash`（被信号打死 / 模拟器报崩溃）和 `exec-confirmed`
   （命令副产物出现）算正向证据；
5. 本机没有 qemu-user 时只生成 PoC（`not-run`），不假装跑过。

Windows 上通常没有 qemu-user，此时这个模块只做 PoC 生成；真正的执行要在
Linux + qemu-user-static（chroot 更好）上跑。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

from mango.dynamic import dynamic_rules
from mango.dynamic import poc_build

ARCH_QEMU = {
    "mips": "qemu-mips", "mips32": "qemu-mips", "mipsbe": "qemu-mips",
    "mipsel": "qemu-mipsel", "mipsle": "qemu-mipsel",
    "arm": "qemu-arm", "armel": "qemu-arm", "aarch64": "qemu-aarch64",
    "armeb": "qemu-armeb",
    "x86": "qemu-i386", "i386": "qemu-i386", "x86_64": "qemu-x86_64",
    "ppc": "qemu-ppc", "powerpc": "qemu-ppc",
}

WWW_DIRS = ("/www", "/webs/www", "/web", "/htdocs", "/var/www")

ELF_MACHINE = {3: "x86", 8: "MIPS", 20: "PPC", 40: "ARM", 62: "x86_64", 183: "aarch64", 243: "MIPS"}


def _rootfs_binary_path(rootfs, binary) -> list[str]:
    """Return the rootfs-absolute target path for a host binary, if possible."""
    if not rootfs or not binary:
        return []
    try:
        root = Path(str(rootfs)).resolve()
        target = Path(str(binary)).resolve()
        relative = target.relative_to(root)
    except (OSError, ValueError):
        return []
    if not relative.parts:
        return []
    return ["/" + relative.as_posix()]


def _compact_service_identity(identity) -> dict:
    """Keep enough listener identity for a per-request receipt, without mounts."""
    if not isinstance(identity, dict):
        return {"schema": "mango-service-identity/1", "verified": None,
                "error": "identity verifier returned a non-object"}
    matched = []
    for listener in identity.get("matched") or []:
        if not isinstance(listener, dict):
            continue
        owners = []
        for owner in (listener.get("owners") or [])[:4]:
            if not isinstance(owner, dict):
                continue
            owners.append({
                key: owner.get(key) for key in
                ("pid", "ppid", "state", "start_time", "target_binary",
                 "binary_sha256")
            })
        matched.append({
            "protocol": listener.get("protocol"),
            "address": listener.get("address"),
            "port": listener.get("port"),
            "state": listener.get("state"),
            "inode": listener.get("inode"),
            "owner_pids": list(listener.get("owner_pids") or [])[:4],
            "owners": owners,
        })
    receipt = {
        "schema": identity.get("schema") or "mango-service-identity/1",
        "host": str(identity.get("host") or ""),
        "port": identity.get("port"),
        "verified": identity.get("verified"),
        "expected_binaries": list(identity.get("expected_binaries") or []),
        "expected_binary_sha256": list(
            identity.get("expected_binary_sha256") or []),
        "matched": matched[:4],
    }
    if identity.get("error"):
        receipt["error"] = str(identity.get("error"))
    return receipt


def _uncovered_service_identity(protocol, expected) -> dict:
    return {
        "schema": "mango-service-identity/1",
        "verified": None,
        "expected_binaries": list(expected or []),
        "expected_binary_sha256": [],
        "matched": [],
        "error": (f"{protocol} protocol is not covered by the "
                  "session listener-identity gate"),
    }


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def guess_arch(binary: str) -> str:
    """ELF 机器号 + 字节序 -> qemu 认的架构名（MIPS 必须区分大小端）。"""
    try:
        with open(binary, "rb") as stream:
            header = stream.read(20)
        if header[:4] != b"\x7fELF":
            return ""
        little = header[5] == 1
        machine = int.from_bytes(header[18:20], "little" if little else "big")
        arch = ELF_MACHINE.get(machine, "")
        if arch == "MIPS":
            return "mipsel" if little else "mips"
        if arch == "ARM":
            return "armel" if little else "armeb"
        return arch
    except OSError:
        return ""


def _guess_server_args(rel: str, rootfs: str | None) -> list[str]:
    """D-Link 的 httpd 不给 `-h /www -p 80` 根本不监听。"""
    if os.path.basename(rel).lower() != "httpd" or not rootfs:
        return []
    for directory in WWW_DIRS:
        if os.path.isdir(os.path.join(rootfs, directory.lstrip("/"))):
            return ["-h", directory, "-p", "{port}"]
    return []


def _busybox_applet(rootfs: str | None, binary: str | None) -> str | None:
    """binfmt 会把 BusyBox 软链接解析成 busybox，丢掉 applet 名。

    `usr/sbin/httpd -> ../../bin/busybox` 这类启动方式需要显式补回
    `httpd` 这个 applet 名，否则 BusyBox 会把第一个参数当成 applet。
    """
    if not rootfs or not binary:
        return None
    root = os.path.abspath(rootfs)
    path = os.path.abspath(binary)
    try:
        if os.path.relpath(path, root).startswith(".."):
            return None
        if not os.path.islink(path):
            return None
        target = os.path.realpath(path)
        if os.path.relpath(target, root).startswith(".."):
            return None
    except ValueError:
        return None
    if os.path.basename(target).lower() != "busybox":
        return None
    applet = os.path.basename(path)
    return None if applet.lower() == "busybox" else applet


def find_runtime(arch: str, rootfs: str | None = None, binary: str = "") -> dict | None:
    """找一个能跑目标二进制的运行时：chroot+binfmt > qemu -L > native。

    chroot 最接近真机：固件里的 `/etc/boa`、`/dev/mtdblock0` 都是绝对路径，
    `-L` 只重定向加载器、不重定向这些路径，服务会直接退出。
    """
    key = (arch or "").lower()
    host = platform.machine().lower()
    native = ((key in ("x86_64", "amd64") and host in ("amd64", "x86_64")) or
              (key in ("x86", "i386") and host in ("amd64", "x86_64", "x86")))
    # Windows 不能直接执行 ELF，只有 POSIX 才允许 native。
    if native and os.name == "posix":
        return {"label": "native", "prefix": [], "env": {},
                "exe": binary, "cwd": os.path.dirname(binary) or "."}

    name = ARCH_QEMU.get(key)
    if not name:
        return None

    if (rootfs and binary and sys.platform.startswith("linux")
            and hasattr(os, "geteuid") and os.geteuid() == 0
            and os.path.exists(f"/proc/sys/fs/binfmt_misc/{name}")):
        root = os.path.abspath(rootfs)
        try:
            rel = os.path.relpath(os.path.abspath(binary), root)
        except ValueError:
            rel = None
        if rel and not rel.startswith(".."):
            runtime = {"label": f"chroot+{name}", "prefix": ["chroot", root], "env": {},
                       "exe": "/" + rel.replace(os.sep, "/"), "cwd": root,
                       "args": _guess_server_args("/" + rel.replace(os.sep, "/"), rootfs)}
            applet = _busybox_applet(root, binary)
            if applet:
                runtime["applet"] = applet
            return runtime

    for candidate in (name, name + "-static", name + ".exe"):
        exe = shutil.which(candidate)
        if exe:
            env = {"QEMU_LD_PREFIX": rootfs} if rootfs else {}
            return {"label": candidate, "prefix": [exe], "env": env,
                    "exe": binary, "cwd": os.path.dirname(binary) or "."}
    return None


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), 0.3):
            return True
    except OSError:
        return False


def _bootstrap_cookie(host: str, port: int, path: str, timeout: float) -> str:
    """发一次普通 GET，取服务端给的 Set-Cookie（Tenda 会先 302 设 cookie）。"""
    import http.client
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("GET", path, headers={"Connection": "close"})
        response = connection.getresponse()
        raw = response.msg.get_all("Set-Cookie") or []
        response.read(256)
        pairs = []
        for header in raw:
            pair = header.split(";", 1)[0].strip()
            if "=" in pair:
                pairs.append(pair)
        return "; ".join(pairs)
    except Exception:                                   # noqa: BLE001
        return ""
    finally:
        connection.close()


def _child_limits() -> None:
    """给子进程上资源围栏，防止固件里的 CGI 递归把自己拉爆宿主机。"""
    try:
        import resource
        try:
            current = sum(1 for entry in os.listdir("/proc") if entry.isdigit())
        except OSError:
            current = 100
        limit = max(200, current + 100)
        resource.setrlimit(resource.RLIMIT_NPROC, (limit, limit))
        resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    except Exception:                                   # noqa: BLE001
        pass


def _runtime_args(runtime: dict, port: int = 80,
                  args: list | None = None) -> list[str]:
    raw = runtime.get("args") if args is None else args
    resolved = [str(item).format(port=port) if "{port}" in str(item) else str(item)
                for item in (raw or [])]
    applet = runtime.get("applet")
    if applet and (not resolved or resolved[0] != str(applet)):
        resolved.insert(0, str(applet))
    return resolved


def runtime_command(runtime: dict, args: list | None = None,
                    port: int = 80) -> list[str]:
    """Build the full argv for a runtime, including any BusyBox applet name."""
    return (list(runtime.get("prefix") or []) + [str(runtime["exe"])]
            + _runtime_args(runtime, port=port, args=args))


def _popen_kwargs(runtime: dict, port: int) -> dict:
    full_env = dict(os.environ)
    full_env.update(runtime.get("env") or {})
    args = _runtime_args(runtime, port=port)
    return {"args": args, "env": full_env,
            "stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE, "cwd": runtime.get("cwd") or ".",
            "start_new_session": True,
            "preexec_fn": _child_limits if os.name == "posix" else None}


def _kill(proc) -> None:
    try:
        if proc is not None and proc.poll() is None:
            try:
                if hasattr(os, "killpg"):
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                else:
                    proc.kill()
            except Exception:                           # noqa: BLE001
                proc.kill()
            proc.wait(timeout=3)
    except Exception:                                   # noqa: BLE001
        pass
    time.sleep(0.2)


def _kill_guest(exe: str) -> None:
    """杀 binfmt 拉起来的进程：它常被 reparent 到 init，进程组 kill 打不到。"""
    if not sys.platform.startswith("linux") or not exe:
        return
    me = os.getpid()
    try:
        pids = [pid for pid in os.listdir("/proc") if pid.isdigit()]
    except OSError:
        return
    for pid in pids:
        if int(pid) == me:
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as stream:
                parts = [part.decode("utf-8", "replace")
                         for part in stream.read().split(b"\0") if part]
        except OSError:
            continue
        if exe in parts and any("binfmt" in part or "qemu" in part for part in parts):
            try:
                os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass


def _drain(proc, wait: float) -> tuple[str, str]:
    try:
        out, err = proc.communicate(timeout=wait)
    except subprocess.TimeoutExpired:
        _kill(proc)
        return "", ""
    return ((out or b"").decode("latin-1", "replace"),
            (err or b"").decode("latin-1", "replace"))


def child_signal_from_trace(text: str) -> str:
    """Return the first fatal child signal visible in a strace window."""
    for name in ServiceSession._CHILD_SIGNALS:
        if re.search(rf"\b{name}\b", str(text or "")):
            return name
    return ""


class ServiceSession:
    """一次启动、多次请求，避免每个请求都重启服务撞端口。"""

    _CHILD_SIGNALS = ("SIGSEGV", "SIGBUS", "SIGABRT", "SIGILL", "SIGFPE")

    def __init__(self, runtime: dict, port: int = 80, ready_timeout: float = 8.0,
                 log=None, host: str = "127.0.0.1",
                 bootstrap_path: str | None = None,
                 capture_log: str | Path | None = None,
                 external_service: bool = False,
                 child_signal_monitor: bool = False,
                 identity_verifier=None, identity_gate: bool = False):
        self.runtime = runtime
        self.port = port
        self.host = host
        self.bootstrap_path = bootstrap_path
        self.cookie = ""
        self.cookie_jar = {}
        self.ready_timeout = ready_timeout
        self.log = log or (lambda *args: None)
        self.capture_log = Path(capture_log) if capture_log else None
        self.proc = None
        self.ok = False
        self.error = ""
        self.label = runtime.get("label", "?")
        self.external_service = external_service
        self.child_signal_monitor = bool(child_signal_monitor)
        self._child_trace_proc = None
        self._child_trace_path = None
        self._child_trace_offset = 0
        self.child_trace_detail = ""
        self.identity_verifier = identity_verifier
        self.identity_gate = bool(identity_gate)
        self.identity_checks = []

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

    def start(self) -> bool:
        if self.ok:
            return True
        if self.external_service:
            if _port_open(self.port, self.host):
                self.ok = True
                if self.child_signal_monitor:
                    self._start_child_signal_monitor()
                return True
            self.error = f"external service is not listening on {self.host}:{self.port}"
            return False
        # 有些服务不看命令行端口（Boa 从 /etc 读配置，固定 80）。
        if self.port != 80 and not _port_open(self.port, self.host) and _port_open(80, self.host):
            self.log(f"    [!] 服务不听 --port {self.port}，它自己开在 80，改用 80")
            self.port = 80
        kwargs = _popen_kwargs(self.runtime, self.port)
        log_handle = None
        if self.capture_log is not None:
            try:
                self.capture_log.parent.mkdir(parents=True, exist_ok=True)
                log_handle = self.capture_log.open("wb")
                kwargs["stdout"] = log_handle
                kwargs["stderr"] = subprocess.STDOUT
            except OSError as exc:                      # noqa: BLE001
                self.error = f"日志文件打不开：{exc}"
                return False
        try:
            self.proc = subprocess.Popen(
                list(self.runtime["prefix"]) + [self.runtime["exe"]] + kwargs.pop("args"),
                **kwargs)
        except Exception as exc:                        # noqa: BLE001
            self.error = f"起不来：{exc}"
            return False
        finally:
            if log_handle is not None:
                log_handle.close()

        watch = [self.port]
        args_text = " ".join(self.runtime.get("args") or [])
        if "{port}" not in args_text and self.port != 80:
            watch.append(80)
        deadline = time.time() + self.ready_timeout
        while time.time() < deadline:
            for candidate in watch:
                if _port_open(candidate, self.host):
                    if candidate != self.port:
                        self.log(f"    [!] 服务开在 {candidate}，改用 {candidate}")
                        self.port = candidate
                    self.ok = True
                    if self.bootstrap_path:
                        cookie = _bootstrap_cookie(
                            self.host, self.port, self.bootstrap_path,
                            max(1.0, min(self.ready_timeout, 5.0)))
                        self.cookie = cookie
                        self.log(f"    bootstrap {self.bootstrap_path}: "
                                 f"cookie={'yes' if cookie else 'no'}")
                    return True
            code = self.proc.poll()
            if code is not None and dynamic_rules.is_crash_code(code):
                break
            time.sleep(0.1)

        detail = ""
        try:
            out, err = _drain(self.proc, 1.0)
            lines = (err or out or "").strip().splitlines()
            detail = lines[-1][:120] if lines else ""
        except Exception:                               # noqa: BLE001
            pass
        self.error = (f"端口 {self.port} 没起来（缺配置 / 要 root 绑 80 / 直接退出）"
                      + (f"：{detail}" if detail else ""))
        return False

    def stop(self) -> None:
        if self.external_service:
            self._stop_child_signal_monitor()
            return
        if self.proc is not None:
            _kill(self.proc)
            _kill_guest(self.runtime.get("exe", ""))
            self.proc = None
        self.ok = False

    def _start_child_signal_monitor(self) -> bool:
        """Attach strace to the external server and watch for child fatal signals."""
        if self._child_trace_proc is not None:
            return True
        try:
            from mango.dynamic import runtime_env
            pids = runtime_env.listener_pids(self.port)
            if not pids:
                self.child_trace_detail = "no listener pid for child-signal monitor"
                return False
            if shutil.which("strace") is None:
                self.child_trace_detail = "strace not installed"
                return False
            fd, path = tempfile.mkstemp(prefix="mango-childtrace-", suffix=".log")
            os.close(fd)
            self._child_trace_path = Path(path)
            self._child_trace_offset = 0
            proc = subprocess.Popen(
                ["strace", "-f", "-p", str(pids[0]), "-s", "100",
                 "-e", "trace=wait4", "-o", path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.25)
            if proc.poll() is not None:
                self.child_trace_detail = (
                    f"strace exited immediately ({proc.returncode})")
                self._child_trace_proc = None
                return False
            self._child_trace_proc = proc
            self.log(f"    [child-signal] strace attached to listener pid {pids[0]}")
            return True
        except Exception as exc:                          # noqa: BLE001
            self.child_trace_detail = f"child-signal monitor failed: {exc!r}"
            return False

    def _stop_child_signal_monitor(self) -> None:
        proc = self._child_trace_proc
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=1)
            except Exception:                             # noqa: BLE001
                try:
                    proc.kill()
                except Exception:                         # noqa: BLE001
                    pass
            self._child_trace_proc = None
        if self._child_trace_path is not None:
            try:
                self._child_trace_path.unlink()
            except OSError:
                pass
            self._child_trace_path = None

    def _arm_child_signal_window(self) -> None:
        if self._child_trace_path is None:
            return
        try:
            self._child_trace_offset = self._child_trace_path.stat().st_size
        except OSError:
            self._child_trace_offset = 0

    def _wait_child_signal(self, wait_s: float = 2.0) -> str:
        if self._child_trace_path is None:
            return ""
        deadline = time.time() + wait_s
        while True:
            try:
                data = self._child_trace_path.read_bytes()
            except OSError:
                data = b""
            text = data[self._child_trace_offset:].decode("utf-8", "replace")
            signal_name = child_signal_from_trace(text)
            if signal_name:
                self._child_trace_offset = len(data)
                return signal_name
            if time.time() >= deadline:
                self._child_trace_offset = len(data)
                return ""
            time.sleep(0.05)

    def request(self, request: dict, timeout: float = 8.0) -> dict:
        started = time.time()
        if not self.ok and not self.start():
            return {"status": "no-listener", "detail": self.error,
                    "elapsed": round(time.time() - started, 1)}

        identity, blocked = self.identity_check_result()
        if blocked is not None:
            return blocked

        jar = getattr(self, "cookie_jar", None) or {}
        if self.cookie or jar:
            request = dict(request)
            headers = dict(request.get("headers") or {})
            cookie_key = next((key for key in headers
                               if str(key).lower() == "cookie"), None)
            if self.cookie:
                if cookie_key is None:
                    headers["Cookie"] = self.cookie
                    cookie_key = "Cookie"
                else:
                    current = str(headers[cookie_key])
                    if "<portal_session_uid>" in current:
                        uid = (self.cookie.split("=", 1)[1]
                               if "=" in self.cookie else self.cookie)
                        headers[cookie_key] = current.replace(
                            "<portal_session_uid>", uid)
                    else:
                        headers[cookie_key] = f"{current}; {self.cookie}"
            if jar:
                if cookie_key is None:
                    headers["Cookie"] = "; ".join(
                        f"{name}={value}" for name, value in jar.items())
                else:
                    current = str(headers[cookie_key])
                    pairs = [part.strip() for part in current.split(";")
                             if part.strip()]
                    names = {part.split("=", 1)[0].strip()
                             for part in pairs if "=" in part}
                    for name, value in jar.items():
                        if name not in names:
                            pairs.append(f"{name}={value}")
                    headers[cookie_key] = "; ".join(pairs)
            request["headers"] = headers

        if (getattr(self, "external_service", False)
                and getattr(self, "child_signal_monitor", False)):
            self._arm_child_signal_window()
        response, connected, sent = b"", False, False
        stage = "connect"
        http_status = None
        declared_length = None
        header_end = -1
        truncated = False
        try:
            connection = socket.create_connection(
                (self.host, request.get("port", self.port)), max(3.0, timeout / 2))
            connected = True
            stage = "send"
            try:
                connection.sendall(poc_build.render_http(request))
                sent = True
                stage = "read"
                connection.settimeout(timeout)
                # A single recv() can stop between headers and body.  Legacy
                # D-Link XML responses (e.g. router_info.xml) can otherwise
                # look empty even though the body arrives in the next TCP
                # segment.  Keep reading until Content-Length is satisfied or
                # the peer closes (all recipes use Connection: close).
                chunks = []
                while len(response) < 1024 * 1024:
                    try:
                        part = connection.recv(4096)
                    except OSError:                     # timeout after partial read
                        break
                    if not part:
                        break
                    chunks.append(part)
                    response = b"".join(chunks)
                    header_end = response.find(b"\r\n\r\n")
                    if header_end < 0:
                        continue
                    for line in response[:header_end].split(b"\r\n"):
                        if line.lower().startswith(b"content-length:"):
                            try:
                                declared_length = int(
                                    line.split(b":", 1)[1].strip())
                            except (IndexError, ValueError):
                                declared_length = None
                    if (declared_length is not None
                            and len(response) >= header_end + 4 + declared_length):
                        break
            finally:
                connection.close()
        except OSError:
            pass

        if response:
            if header_end < 0:
                header_end = response.find(b"\r\n\r\n")
            first_line = response.split(b"\r\n", 1)[0].split()
            if len(first_line) >= 2 and first_line[1].isdigit():
                http_status = int(first_line[1])
            truncated = (len(response) >= 1024 * 1024
                         or (declared_length is not None and header_end >= 0
                             and len(response) < header_end + 4 + declared_length))

        if response:
            jar = getattr(self, "cookie_jar", None)
            if jar is None:
                jar = {}
                self.cookie_jar = jar
            for line in response.split(b"\r\n"):
                if not line.lower().startswith(b"set-cookie:"):
                    continue
                first = line.split(b":", 1)[1].strip().split(b";", 1)[0].strip()
                if b"=" not in first:
                    continue
                name, value = first.split(b"=", 1)
                name = name.decode("latin-1").strip()
                if name:
                    jar[name] = value.decode("latin-1").strip()

        # 目标常常是「响应写完/连接断掉」之后才退出。响应已经返回时也不能
        # 立刻 poll，否则会把延迟几十到几百毫秒的 SIGSEGV 误记成 no-crash。
        if self.proc is not None and self.proc.poll() is None:
            deadline = time.time() + 0.6
            while time.time() < deadline and self.proc.poll() is None:
                time.sleep(0.05)

        crashed, code, text = False, None, ""
        if self.proc is not None and self.proc.poll() is not None:
            code = self.proc.returncode
            try:
                out, err = _drain(self.proc, 0.5)
                text = (out or "") + (err or "")
            except Exception:                           # noqa: BLE001
                text = ""
            if dynamic_rules.is_crash_code(code) or dynamic_rules.crash_text(text):
                crashed = True
                self.ok = False
            elif not _port_open(self.port, self.host):
                self.ok = False                         # 单请求型服务，下次重启

        child_signal = ""
        if (not crashed and getattr(self, "external_service", False)
                and getattr(self, "child_signal_monitor", False)):
            child_signal = self._wait_child_signal(
                min(2.0, max(0.5, timeout)))
            if child_signal:
                crashed = True
        response_text = response[:65536].decode("latin-1", "replace")
        status = dynamic_rules.result_status(crashed=crashed, sent=sent,
                                             text=text, exit_code=code)
        auth = (dynamic_rules.auth_challenge(response_text)
                if status == "no-crash" else None)
        if auth:
            status = "auth-required"
        signal_name = (child_signal or
                       (dynamic_rules.signal_of(text, code) if crashed else ""))
        out = {"status": status, "exit": code, "signal": signal_name,
                "elapsed": round(time.time() - started, 1),
                "resp": response[:300].decode("latin-1", "replace"),
                "resp_full": response_text,
                "resp_len": len(response), "runtime": self.label,
                "connected": connected, "sent": sent,
                "http_status": http_status,
                "transport": {
                    "connected": connected, "sent": sent, "stage": stage,
                    "http_status": http_status, "bytes": len(response),
                    "content_length": declared_length,
                    "truncated": bool(truncated),
                    "elapsed_ms": round((time.time() - started) * 1000),
                },
                "stderr": text[:400]}
        if auth:
            out["auth_challenge"] = auth
            target = auth.get("location") or f"HTTP {auth.get('http_status')}"
            out["note"] = ("认证/登录重定向（登录页/401/403 -> "
                           f"{target}）：请求未证实到达目标 sink，不能算未崩溃；"
                           "可能来自认证层或 handler 自身守卫")
        if child_signal:
            out["child_crash"] = True
            out["child_signal"] = child_signal
        if identity is not None:
            out["service_identity"] = identity
        return out

    def _identity_check(self):
        verifier = getattr(self, "identity_verifier", None)
        if not callable(verifier):
            return None
        try:
            identity = verifier()
        except Exception as exc:                           # noqa: BLE001
            identity = {"schema": "mango-service-identity/1",
                        "verified": None,
                        "error": f"{type(exc).__name__}: {exc}"}
        if not isinstance(identity, dict):
            identity = {"schema": "mango-service-identity/1",
                        "verified": None,
                        "error": "identity verifier returned a non-object"}
        checks = getattr(self, "identity_checks", None)
        if checks is None:
            checks = []
            self.identity_checks = checks
        checks.append(identity)
        return identity

    def identity_check_result(self):
        """Return ``(receipt, blocked_result)`` for one request gate check."""
        started = time.time()
        identity = self._identity_check()
        if not getattr(self, "identity_gate", False):
            return identity, None
        if identity is not None and identity.get("verified") is True:
            return identity, None
        if identity is None:
            identity = {"schema": "mango-service-identity/1",
                        "verified": None,
                        "error": "no identity verifier configured"}
        reason = ("listener binary identity mismatch"
                  if identity.get("verified") is False
                  else "listener identity could not be verified")
        return identity, {
            "status": "service-identity-failed",
            "detail": reason,
            "elapsed": round(time.time() - started, 1),
            "runtime": getattr(self, "label", "?"),
            "resp": "", "resp_len": 0,
            "signal": "", "exit": None,
            "service_identity": identity,
            "identity_gate": "strict",
        }


def run_request(request: dict, runtime: dict, timeout: float = 8.0,
                ready_timeout: float = 8.0, host: str = "127.0.0.1",
                bootstrap_path: str | None = None) -> dict:
    """起一次服务、发一个请求、杀掉。起不来如实报 no-listener。"""
    session = ServiceSession(runtime, port=request.get("port", 80),
                             ready_timeout=ready_timeout, host=host,
                             bootstrap_path=bootstrap_path)
    try:
        if not session.start():
            return {"status": "no-listener", "detail": session.error,
                    "resp": "", "resp_len": 0}
        return session.request(request, timeout=timeout)
    finally:
        session.stop()
        _kill_guest(runtime.get("exe", ""))


def run_isolated_request(request: dict, runtime: dict, timeout: float = 8.0,
                         host: str = "127.0.0.1",
                         bootstrap_path: str | None = None) -> dict:
    """起一次独立服务发请求；清理残留并处理偶发的启动竞争。"""
    _kill_guest(runtime.get("exe", ""))
    time.sleep(0.3)
    result = run_request(request, runtime, timeout=timeout, host=host,
                         bootstrap_path=bootstrap_path)
    if result.get("status") == "no-listener":
        # 两次都失败仍然如实报 no-listener，不把它改写成 no-crash。
        _kill_guest(runtime.get("exe", ""))
        time.sleep(0.5)
        result = run_request(request, runtime, timeout=timeout, host=host,
                             bootstrap_path=bootstrap_path)
    return result


def run_udp_request(request: dict, timeout: float = 8.0,
                    multicast_interface: str | None = None) -> dict:
    """Send one recorded UDP datagram (SSDP M-SEARCH) and report send status."""
    started = time.time()
    payload = str(request.get("udp_payload") or "")
    host = str(request.get("host") or "")
    port = int(request.get("port") or 1900)
    sock = None
    try:
        try:
            multicast = 224 <= int(host.split(".", 1)[0]) <= 239
        except (TypeError, ValueError):
            multicast = False
        if multicast and multicast_interface:
            from mango.dynamic import runtime_env
            runtime_env.ensure_multicast_route(
                str(multicast_interface), log=lambda *a: None)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(payload.encode("utf-8"), (host, port))
        return {"status": "no-crash", "exit": None, "signal": "",
                "elapsed": round(time.time() - started, 2),
                "resp": "", "resp_len": 0}
    except OSError as exc:
        return {"status": "no-listener", "exit": None, "signal": "",
                "elapsed": round(time.time() - started, 2),
                "detail": str(exc), "resp": "", "resp_len": 0}
    finally:
        if sock is not None:
            sock.close()


def _m60_dhmapi_state(session, timeout: float, log=print) -> dict:
    state = getattr(session, "_m60_dhmapi_state", None)
    if state is not None:
        return state
    from mango.dynamic import m60_dhmapi
    client = m60_dhmapi.DHMAPIExploit(
        f"http://{session.host}:{session.port}", timeout)
    deadline = time.monotonic() + max(30.0, timeout * 3)
    uid = client.login_request(deadline)
    _, keystream = client.harvest_device_settings_and_keystream(
        uid, deadline)
    state = {"client": client, "uid": uid, "keystream": keystream,
             "deadline": deadline}
    session._m60_dhmapi_state = state
    return state


def run_dhmapi_request(session, request: dict, timeout: float = 8.0,
                       log=print) -> dict:
    """Run one reviewed M60 DHMAPI protected action via the auth bypass."""
    started = time.time()
    action = str(request.get("dhmapi_action") or "")
    body = str(request.get("dhmapi_body") or request.get("body") or "")
    try:
        state = _m60_dhmapi_state(session, timeout, log=log)
        prefix, status, _headers, resp = state["client"].call_protected(
            state["uid"], state["keystream"], action, body,
            state["deadline"])
        text = resp.decode("latin-1", "replace")
        return {
            "status": "no-crash", "exit": None, "signal": "",
            "elapsed": round(time.time() - started, 1),
            "http": status, "resp": text[:300],
            "resp_full": text[:65536], "resp_len": len(resp),
            "runtime": "m60_dhmapi", "dhmapi_action": action,
            "dhmapi_prefix": prefix,
        }
    except Exception as exc:                          # noqa: BLE001
        detail = f"{type(exc).__name__}: {exc}"
        low = detail.lower()
        closed = (isinstance(exc, ConnectionError)
                  or "remote end closed" in low
                  or "connection reset" in low
                  or "connection aborted" in low
                  or "remote disconnected" in low)
        return {
            "status": "crash" if closed else "no-listener",
            "exit": None, "signal": "",
            "elapsed": round(time.time() - started, 1),
            "http": "closed-without-response" if closed else "",
            "detail": detail, "runtime": "m60_dhmapi",
            "dhmapi_action": action,
        }


def _response_body_text(resp):
    text = str(resp or "")
    head, sep, body = text.partition("\r\n\r\n")
    if not sep:
        return text
    if "transfer-encoding: chunked" not in head.lower():
        return body
    out = []
    data = body.encode("latin-1", "replace")
    while data:
        line, sep, rest = data.partition(b"\r\n")
        if not sep:
            out.append(data)
            break
        try:
            size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            out.append(data)
            break
        if size == 0:
            break
        out.append(rest[:size])
        data = rest[size + 2:]
    return b"".join(out).decode("latin-1", "replace")


def _response_json(resp):
    text = _response_body_text(resp)
    marker = text.find("{")
    if marker < 0:
        raise ValueError("auth response did not contain JSON")
    value, _end = json.JSONDecoder().raw_decode(text, marker)
    if not isinstance(value, dict):
        raise ValueError("auth response JSON is not an object")
    return value


def _dlink_webaccess_login(session, flow, timeout, log=print):
    """Perform the WebAccess challenge login used by DIR-816L scands."""
    host = session.host
    port = int(flow.get("login_port") or 8181)
    path = str(flow.get("path") or "/dws/api/Login")
    user = str(flow.get("user") or "admin")
    password = str(flow.get("password") or "")
    request = {
        "function": "<dlink-webaccess-login>", "method": "GET", "path": path,
        "host": host, "port": port, "headers": {"Host": f"{host}:{port}"},
        "body": "", "param": "", "value": "",
    }
    challenge_reply = session.request(request, timeout=timeout)
    challenge_doc = _response_json(challenge_reply.get("resp"))
    uid = str(challenge_doc.get("uid") or "")
    challenge = str(challenge_doc.get("challenge") or "")
    if not uid or not challenge:
        raise ValueError("WebAccess login challenge missing uid/challenge")
    digest = hmac.new(password.encode("utf-8"),
                      (user + challenge).encode("utf-8"), hashlib.md5).hexdigest()
    body = urllib.parse.urlencode({"id": user, "password": digest})
    login = {
        "function": "<dlink-webaccess-login>", "method": "POST", "path": path,
        "host": host, "port": port,
        "headers": {"Host": f"{host}:{port}", "Cookie": f"uid={uid}",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": str(len(body)), "Connection": "close"},
        "body": body, "param": "password", "value": digest,
    }
    login_reply = session.request(login, timeout=timeout)
    login_doc = _response_json(login_reply.get("resp"))
    if str(login_doc.get("status")) not in {"ok", "success"}:
        raise ValueError("WebAccess login was not accepted")
    session.cookie = f"uid={uid}"
    log(f"    auth flow dlink-webaccess: uid acquired, login ok")
    return {"kind": "dlink_webaccess_v1", "ok": True, "login_port": port}


def _prepare_auth_flows(session, selected, recipes, recipe_module, timeout, log=print):
    """Run any auth flow declared by the selected executable recipes."""
    done = set()
    records = []
    for item in selected:
        recipe = recipe_module.select_recipe_for_queue(recipes, item["queue"])
        flow = ((recipe or {}).get("request") or {}).get("auth_flow")
        if not isinstance(flow, dict):
            continue
        kind = str(flow.get("kind") or "")
        key = (kind, flow.get("login_port"), flow.get("path"))
        if key in done:
            continue
        done.add(key)
        if kind == "dlink_webaccess_v1":
            records.append(_dlink_webaccess_login(session, flow, timeout, log=log))
        else:
            raise ValueError(f"unsupported recipe auth_flow: {kind}")
    return records


def _with_auth(request: dict, auth: str | None) -> dict:
    """Basic Auth：Edimax 这类固件后台不带认证头只会拿到登录页。"""
    if not auth or ":" not in auth:
        return request
    token = base64.b64encode(auth.encode()).decode()
    out = dict(request)
    headers = dict(request.get("headers") or {})
    headers["Authorization"] = f"Basic {token}"
    out["headers"] = headers
    return out


def _effect_path(rootfs: str | None, path: str) -> str:
    if rootfs and os.path.isdir(rootfs) and str(path).startswith("/"):
        return os.path.join(rootfs, str(path).lstrip("/"))
    return str(path)


def _read_effect(path: str) -> str:
    try:
        with open(path, "rb") as stream:
            return stream.read(300).decode("utf-8", "replace")
    except OSError:
        return ""


def _wait_effect(path: str, timeout: float = 3.0) -> bool:
    """Some triggered commands create the marker asynchronously."""
    deadline = time.time() + max(0.0, float(timeout))
    while True:
        if os.path.exists(path):
            return True
        if time.time() >= deadline:
            return False
        time.sleep(0.1)


def _iter_named_effects(rootfs: str, name: str):
    """Yield regular files named ``name`` anywhere below a rootfs."""
    root = os.path.abspath(rootfs)
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs
                   if d not in ("proc", "sys")
                   and not os.path.islink(os.path.join(current, d))]
        if name in files:
            path = os.path.join(current, name)
            if os.path.isfile(path):
                yield path


def _remove_named_effects(rootfs: str, name: str) -> int:
    removed = 0
    for path in list(_iter_named_effects(rootfs, name)):
        try:
            os.remove(path)
            removed += 1
        except OSError:
            pass
    return removed


def _wait_named_effect(rootfs: str, name: str, timeout: float = 3.0):
    """Wait for a handler-created marker whose cwd is not known in advance."""
    deadline = time.time() + max(0.0, float(timeout))
    while True:
        for path in _iter_named_effects(rootfs, name):
            return path
        if time.time() >= deadline:
            return None
        time.sleep(0.1)


def _wait_any_named_effect(rootfs: str, names, timeout: float = 3.0):
    deadline = time.time() + max(0.0, float(timeout))
    while True:
        for name in names or []:
            for path in _iter_named_effects(rootfs, name):
                return path
        if time.time() >= deadline:
            return None
        time.sleep(0.1)


def _review_endpoint(report: dict) -> bool:
    """review 函数只有在明确映射到 HTTP handler 时才值得动态验证。"""
    try:
        from mango.dynamic import poc_build
        endpoint = poc_build.endpoint_for(
            report.get("endpoints") or [],
            str(report.get("function") or ""),
            str(report.get("address") or ""))
    except Exception:                                       # noqa: BLE001
        return False
    mapping = endpoint.get("mapping") or {}
    return bool(endpoint.get("uri")
                and mapping.get("mapping_status") == "found")


def _queue_chains(report: dict, only: str | None,
                  allow_review: bool = False,
                  allow_caller: bool = False,
                  firmware_endpoints=None) -> tuple[list[dict], list[dict]]:
    """从 dynamic_queue / keep 里取待验证的链；配置源无法用 HTTP 控制，跳过。"""
    chains = (report.get("flow") or {}).get("chains") or []
    queue = report.get("dynamic_queue")
    keep = report.get("keep") or {}
    if queue and keep.get("decision") == "keep":
        # Reports produced by older Study runs can have a queue that merged
        # two different sinks in one function.  In particular an unbounded
        # helper copy can hide a bounded stack copy, which is the much better
        # dynamic target.  Refresh only in that situation, so existing valid
        # queues keep their order and request budget.
        queued = {item.get("chain_index") for item in queue}
        missing_bounded = False
        for decision in keep.get("chains") or []:
            if decision.get("decision") != "keep":
                continue
            index = decision.get("chain_index")
            if index in queued or not isinstance(index, int) or not 0 <= index < len(chains):
                continue
            destination = (chains[index].get("memory_write") or {}).get("destination") or {}
            capacity = (destination.get("capacity_bytes")
                        if isinstance(destination, dict) else None)
            if isinstance(capacity, int):
                missing_bounded = True
                break
        if missing_bounded:
            try:
                from mango.rules import function_keep
                refreshed = function_keep.dynamic_queue(
                    [keep], chains, max(1, len(queue)))
            except Exception:                           # noqa: BLE001
                refreshed = []
            if refreshed:
                queue = refreshed
    if (not queue and allow_review
            and keep.get("decision") == "review"
            and (keep.get("keep_count") or keep.get("review_count"))
            and _review_endpoint(report)):
        # Study keeps wrapper-mediated chains at function-level "review" when
        # the overflow is not confirmed statically; dynamic validation is how
        # such a candidate gets confirmed.  Require an explicit mapped
        # endpoint so helpers without an HTTP entry point stay untouched.
        try:
            from mango.rules import function_keep
            queue = function_keep.dynamic_queue(
                [keep], chains, max(1, min(2, len(chains))),
                include_review=True)
        except Exception:                                   # noqa: BLE001
            queue = []
    if (not queue and allow_caller
            and keep.get("decision") == "filtered"
            and keep.get("keep_count")):
        # A helper filtered only for lacking its own endpoint is reachable via
        # the handler recorded in the chain's source location.  The caller
        # mapping is validated by auto_batch.helper_candidate.
        try:
            from mango.dynamic import auto_batch
            if auto_batch.helper_candidate(report, firmware_endpoints or []):
                from mango.rules import function_keep
                queue = function_keep.dynamic_queue(
                    [keep], chains, max(1, min(2, len(chains))),
                    include_filtered=True)
        except Exception:                                   # noqa: BLE001
            queue = []
    if not queue:
        decisions = (report.get("keep") or {}).get("chains") or []
        queue = [{"chain_index": item.get("chain_index"),
                  "function": report.get("function"),
                  "address": report.get("address")}
                 for item in decisions if item.get("decision") == "keep"]
    selected, skipped = [], []
    for item in queue:
        index = item.get("chain_index")
        if not isinstance(index, int) or not 0 <= index < len(chains):
            continue
        function = str(item.get("function") or report.get("function") or "")
        if only and only.lower() not in function.lower():
            continue
        chain = chains[index]
        kind = str((chain.get("source") or {}).get("kind") or "")
        if kind == "configuration_unverified":
            skipped.append({"chain_index": index, "function": function,
                            "reason": "配置源（NVRAM/配置文件），HTTP 请求无法控制"})
            continue
        selected.append({"queue": item, "chain": chain})
    return selected, skipped


def _load_page_forms(rootfs: str | None) -> dict:
    if not rootfs:
        return {}
    try:
        from mango.analysis import page_endpoint_analysis
        forms = page_endpoint_analysis.scan_forms(rootfs)
    except Exception:                                      # noqa: BLE001
        return {}
    out = {}
    for form in forms:
        endpoint = str(form.get("endpoint") or "")
        if endpoint:
            out.setdefault(endpoint, []).append(form)
    return out


def _load_page_js_fields(rootfs: str | None) -> dict:
    if not rootfs:
        return {}
    try:
        from mango.analysis import page_endpoint_analysis
        schemas = page_endpoint_analysis.scan_js_request_schemas(rootfs)
        return schemas if isinstance(schemas, dict) else {}
    except Exception:                                      # noqa: BLE001
        return {}


def _companion_fields_for(forms_by_endpoint: dict, endpoint_uri: str,
                          tainted_param: str) -> dict:
    if not forms_by_endpoint or not endpoint_uri or not tainted_param:
        return {}
    try:
        from mango.analysis import page_endpoint_analysis
        uri = page_endpoint_analysis.normalize_endpoint(endpoint_uri)
    except Exception:                                      # noqa: BLE001
        return {}
    needle = str(tainted_param).lower()
    for form in forms_by_endpoint.get(uri) or []:
        params = {str(name).lower() for name in form.get("fields") or []}
        if needle not in params:
            continue
        defaults = {
            str(name): str(value)
            for name, value in (form.get("hidden_defaults") or {}).items()
            if str(name).lower() != needle and str(value)
        }
        if defaults:
            return defaults
    return {}


def _guard_companion_fields(report: dict, source_param: str,
                            channel: str) -> dict:
    """Use static guard fields as benign form companions for the source field."""
    if isinstance(channel, (tuple, list)):
        channel = channel[0] if channel else ""
    channel = str(channel or "").lower()
    if channel not in {"form", "query"} or not source_param:
        return {}
    try:
        from mango.dynamic import guard_fields
        candidates = guard_fields.field_candidates(
            report, "AAAAA", source_param=source_param, max_candidates=1)
    except Exception:                                      # noqa: BLE001
        return {}
    if not candidates:
        return {}
    needle = str(source_param).lower()
    return {str(name): str(value) for name, value in candidates[0].items()
            if str(name).lower() != needle}


def _restart_external_session(*, session, runtime, session_kwargs,
                              chain_restart, before_chain_index, function,
                              log):
    """Call a caller restart hook and reconnect a shared external session.

    The restart mechanism belongs to the accepted-adapter layer (it knows the
    service start steps).  This helper only invokes that hook, tears down the
    old external session monitor, and reconnects.  If reconnecting fails, the
    old session is returned so requests still honestly report no-listener
    instead of falling back to a locally started service.
    """
    try:
        record = chain_restart(before_chain_index=before_chain_index,
                               function=function)
    except Exception as exc:                               # noqa: BLE001
        record = {"ok": False, "status": "chain_restart_error",
                  "error": f"{type(exc).__name__}: {exc}"}
    if isinstance(record, dict):
        record = dict(record)
    else:
        record = {"ok": False, "status": "chain_restart_invalid_result"}
    record.setdefault("before_chain_index", before_chain_index)
    record.setdefault("function", function)
    try:
        if session is not None:
            session.stop()
    except Exception:                                      # noqa: BLE001
        pass
    new_session = None
    if session_kwargs is not None:
        try:
            candidate = ServiceSession(runtime, **session_kwargs)
            if candidate.start():
                new_session = candidate
            else:
                log(f"    [!] 重启后服务没起来：{candidate.error}")
        except Exception as exc:                           # noqa: BLE001
            log(f"    [!] 重启后会话失败：{exc}")
    return record, new_session if new_session is not None else session


def run_queue(report: dict, binary: str, *, rootfs: str | None = None,
              port: int = 80, arch: str | None = None, cmd: str | None = None,
              check: str | None = None, check_search: bool = False,
              short_check: str | None = None,
              auth: str | None = None,
              max_payloads: int = 6, timeout: float = 8.0, dry_run: bool = False,
              one_shot: bool = False, retry_on_error: bool = True,
              allow_stale: bool = False,
              only: str | None = None, host: str = "127.0.0.1",
              bootstrap_path: str | None = None, pre_requests=None,
              use_recipes: bool = False, recipes=None,
              external_service: bool = False,
              capture_log: str | Path | None = None,
              multicast_interface: str | None = None,
              child_signal_monitor: bool = False,
              review_queue: bool = False,
              caller_queue: bool = False,
              chain_restart=None,
              control_request=None,
              firmware_endpoints=None,
              service_identity_expected=None,
              service_identity_gate: bool = False,
              service_identity_record: bool = False,
              service_identity_verifier=None,
              log=print) -> dict:
    """跑一轮动态验证，返回结果（不写文件）。"""
    if type(max_payloads) is not int or max_payloads < 1:
        raise ValueError("max_payloads 必须是正整数")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port 必须在 1..65535")
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("timeout 必须大于 0")
    if check_search:
        if not check or not rootfs:
            raise ValueError("check_search requires check and rootfs")
        if "/" in check or "\\" in check or check in (".", ".."):
            raise ValueError("check_search requires a bare marker filename")
    if short_check:
        if not check_search:
            raise ValueError("short_check requires check_search")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,8}", str(short_check)):
            raise ValueError("short_check must be a short bare marker filename")
    base_pre_steps = list((pre_requests or {}).get("steps") or []) if pre_requests else []
    base_pre_scope = str((pre_requests or {}).get("scope")
                         or "per_request").lower()
    if base_pre_steps and one_shot:
        raise ValueError("pre-request sequence 需要共享服务会话，不能和 --one-shot 同用")
    if external_service and one_shot:
        raise ValueError("external_service cannot be combined with one_shot")
    if (service_identity_gate or service_identity_record) and one_shot:
        raise ValueError(
            "service identity receipts/gate require a shared service session; "
            "do not combine them with one_shot")
    expected_identity = [str(item) for item in
                         (service_identity_expected or []) if item]
    if (service_identity_record or service_identity_gate) and not expected_identity:
        expected_identity = _rootfs_binary_path(rootfs, binary)
    if (service_identity_gate and not dry_run
            and service_identity_verifier is None
            and not expected_identity):
        raise ValueError(
            "service_identity_gate requires service_identity_expected "
            "(or a binary inside rootfs)")
    identity_checks = []
    raw_identity_verifier = service_identity_verifier
    if (raw_identity_verifier is None and expected_identity
            and (service_identity_record or service_identity_gate)):
        def raw_identity_verifier():
            from mango.dynamic import init_runtime
            return init_runtime.verify_listener_identity(
                rootfs, host=host, port=port,
                expected_binaries=expected_identity)
    identity_verifier = None
    if raw_identity_verifier is not None:
        def identity_verifier():
            try:
                identity = raw_identity_verifier()
            except Exception as exc:                   # noqa: BLE001
                identity = {"schema": "mango-service-identity/1",
                            "verified": None,
                            "error": f"{type(exc).__name__}: {exc}"}
            receipt = _compact_service_identity(identity)
            identity_checks.append(receipt)
            return receipt
    if use_recipes and recipes is None:
        from mango.dynamic import trigger_recipes
        recipes = trigger_recipes.load_recipes()
    if recipes is None:
        recipes = []
    trigger_recipes = None
    if use_recipes:
        from mango.dynamic import trigger_recipes
    binary = str(Path(binary).resolve())
    expected = str(report.get("binary_sha256") or "").lower()
    actual = sha256_file(binary)
    if expected and expected != actual and not allow_stale:
        raise ValueError("二进制哈希与报告不一致：把 A 版本的链打给 B 版本，"
                         "「没崩」会变成最坏的结论。确认后加 --allow-stale")
    selected, skipped = _queue_chains(
        report, only, allow_review=review_queue,
        allow_caller=caller_queue, firmware_endpoints=firmware_endpoints)
    if not selected:
        if skipped:
            raise ValueError(f"没有可验证的外部输入链；跳过了 {len(skipped)} 条配置源链"
                             "（NVRAM/配置文件无法用 HTTP 请求控制）")
        raise ValueError("dynamic_queue 里没有可验证的 keep 链；先跑 study 并确认 keep 结果")

    lua_only = False
    if use_recipes and recipes and trigger_recipes is not None:
        chosen = [trigger_recipes.select_recipe_for_queue(recipes, item["queue"])
                  for item in selected]
        lua_only = bool(chosen) and all(
            recipe and (recipe.get("request") or {}).get("raw_lua") is True
            for recipe in chosen)
    arch = arch or guess_arch(binary)
    runtime = find_runtime(arch, rootfs, binary)
    label = runtime["label"] if runtime else None
    measurements = {"arch": arch, "runtime": label, "binary": binary,
                    "binary_sha256": actual, "port": port, "dry_run": dry_run,
                    "max_payloads": max_payloads, "timeout": timeout, "cmd": cmd,
                    "check": check, "check_search": bool(check_search),
                    "short_check": short_check,
                    "one_shot": one_shot, "retry_on_error": retry_on_error,
                    "rootfs": rootfs,
                    "host": host, "bootstrap_path": bootstrap_path,
                    "use_recipes": bool(use_recipes),
                     "external_service": bool(external_service),
                     "multicast_interface": multicast_interface,
                     "child_signal_monitor": bool(child_signal_monitor),
                     "pre_request_scope": base_pre_scope,
                     "caller_queue": bool(caller_queue)}
    if (service_identity_record or service_identity_gate
            or service_identity_verifier is not None):
        measurements.update({
            "service_identity_record": bool(service_identity_record),
            "service_identity_gate": bool(service_identity_gate),
            "service_identity_expected": expected_identity,
        })
    if pre_requests:
        measurements["pre_requests"] = pre_requests

    control = None
    env_broken = False
    session = None
    session_kwargs = None
    chain_restarts = []
    previous_chain_crashed = False
    if lua_only:
        control = {"status": "no-crash",
                   "detail": "Lua function harness; no HTTP service required"}
    elif label and not dry_run:
        try:
            session_kwargs = dict(port=port, log=log, host=host,
                                  bootstrap_path=bootstrap_path)
            if capture_log:
                session_kwargs["capture_log"] = capture_log
            if external_service:
                session_kwargs["external_service"] = True
            if external_service and child_signal_monitor:
                session_kwargs["child_signal_monitor"] = True
            if identity_verifier is not None:
                session_kwargs["identity_verifier"] = identity_verifier
                session_kwargs["identity_gate"] = bool(service_identity_gate)
            session = ServiceSession(runtime, **session_kwargs)
            if not session.start():
                log(f"    [!] 服务没起来：{session.error}")
                session = None
        except Exception as exc:                        # noqa: BLE001
            log(f"    [!] 会话启动失败：{exc}")
            session = None
        control_label = "无害 GET /"
        if isinstance(control_request, dict):
            control_label = ("accepted adapter 健康请求 "
                             + str(control_request.get("method") or "GET")
                             + " " + str(control_request.get("path") or ""))
        log(f"    对照组（{control_label}）… ")
        if session is not None:
            control_probe = poc_build.control_request(session.port, host=host)
            if isinstance(control_request, dict):
                control_probe = dict(control_request)
                control_probe["host"] = host
                control_probe["port"] = session.port
                control_probe.setdefault("method", "GET")
                control_probe.setdefault("body", "")
                headers = dict(control_probe.get("headers") or {})
                host_header = (host if session.port == 80
                               else f"{host}:{session.port}")
                headers["Host"] = host_header
                headers.setdefault("Connection", "close")
                control_probe["headers"] = headers
                control_probe.setdefault(
                    "desc", "对照组：来自 accepted adapter 的健康请求")
                measurements["control_request"] = {
                    "method": control_probe["method"],
                    "path": str(control_probe.get("path") or ""),
                }
            control = session.request(_with_auth(control_probe, auth),
                                      timeout=timeout)
        else:
            control = {"status": "no-listener", "detail": "服务没起来"}
        log(f"      {control['status']}")
        env_broken = control.get("status") == "crash"
        if env_broken:
            log("[!] 对照组也崩了 —— 这是环境问题（缺 NVRAM/缺设备），不是漏洞；"
                "下面全部按「未验证」算")
    if session is not None and trigger_recipes is not None:
        try:
            auth_flows = _prepare_auth_flows(
                session, selected, recipes, trigger_recipes, timeout, log=log)
            if auth_flows:
                measurements["auth_flows"] = auth_flows
        except Exception as exc:                          # noqa: BLE001
            env_broken = True
            measurements["auth_flow_error"] = str(exc)
            log(f"[!] 认证流失败，不把后续请求当 no-crash：{exc}")

    effect_path = (_effect_path(rootfs, check)
                   if check and not check_search else None)
    effect_search = check if check_search else None
    short_search = str(short_check) if (short_check and check_search) else None
    effective_port = session.port if session is not None else port
    page_forms = _load_page_forms(rootfs)
    page_js_fields = _load_page_js_fields(rootfs)
    endpoints = list(report.get("endpoints") or [])
    if firmware_endpoints:
        seen = {(item.get("endpoint"),
                 item.get("handler") or item.get("handler_name"),
                 item.get("handler_address"),
                 item.get("mapping_status"))
                for item in endpoints if isinstance(item, dict)}
        for item in firmware_endpoints:
            if not isinstance(item, dict):
                continue
            key = (item.get("endpoint"),
                   item.get("handler") or item.get("handler_name"),
                   item.get("handler_address"),
                   item.get("mapping_status"))
            if key not in seen:
                seen.add(key)
                endpoints.append(item)
    report_function = str(report.get("function") or "")
    report_address = str(report.get("address") or "")
    if not poc_build.endpoint_for(endpoints, report_function, report_address):
        try:
            from mango.analysis import page_endpoint_analysis, route_callers
            derived = route_callers.calling_routes(
                binary, report_address, report_function)
            def _form_count(mapping):
                uri = page_endpoint_analysis.normalize_endpoint(
                    mapping.get("endpoint"))
                return len(page_forms.get(uri) or [])
            derived.sort(key=lambda item: (_form_count(item),
                                           str(item.get("endpoint") or "")))
            for mapping in derived:
                mapping.setdefault("evidence", {})["static_form_count"] = _form_count(mapping)
            endpoints.extend(derived)
        except Exception:                               # noqa: BLE001
            pass

    if one_shot and session is not None:
        # 每个载荷各自起服务时，先释放对照组占用的端口，否则后面的
        # run_request 永远绑不上 80，会全部误报成 no-listener。
        session.stop()
        session = None
    results = []
    report_chains = (report.get("flow") or {}).get("chains") or []
    report_fields = poc_build.function_request_fields(report_chains)
    sscanf_hints = poc_build.sscanf_hints_by_function(report_chains)
    try:
        for item in selected:
            chain = item["chain"]
            function = str(item["queue"].get("function") or report.get("function") or "")
            chain_index = item["queue"].get("chain_index")
            if (external_service and not env_broken and session is not None
                    and chain_restart is not None
                    and (previous_chain_crashed or not _port_open(
                        session.port, session.host))):
                reason = ("previous chain crashed" if previous_chain_crashed
                          else "service unreachable")
                log(f"    [chain] {reason} before chain {chain_index}; "
                    "restarting external service")
                restart, session = _restart_external_session(
                    session=session, runtime=runtime,
                    session_kwargs=session_kwargs,
                    chain_restart=chain_restart,
                    before_chain_index=chain_index, function=function, log=log)
                chain_restarts.append(restart)
                previous_chain_crashed = False
                log(f"    [chain] restart: {restart.get('status')} "
                    f"{restart.get('failed_action') or ''}")
            address = str(item["queue"].get("address") or report.get("address") or "")
            endpoint = poc_build.endpoint_for(endpoints,
                                              function, address)
            if not endpoint and caller_queue:
                endpoint = poc_build.caller_endpoint_for(endpoints, chain)
                if endpoint:
                    log(f"    caller endpoint {endpoint.get('uri')} "
                        f"({endpoint.get('caller')})")
            page_fields = []
            if endpoint and endpoint.get("uri"):
                from mango.analysis import page_endpoint_analysis
                uri = page_endpoint_analysis.normalize_endpoint(
                    endpoint.get("uri"))
                tail = uri.rstrip("/").rsplit("/", 1)[-1]
                for candidate in (uri, "/goform/" + tail,
                                  "/cgi-bin/" + tail):
                    if candidate in page_js_fields:
                        page_fields = page_js_fields[candidate]
                        break
            chain_address = str(
                ((chain.get("sink") or {}).get("function_address")
                 or ((chain.get("source") or {}).get("location") or {}
                     ).get("function_address") or "")).lower()
            adapted = poc_build.adapt_chain(
                chain, function, address,
                page_params=(endpoint or {}).get("params"),
                function_fields=report_fields,
                page_fields=page_fields,
                sscanf_hint=sscanf_hints.get(chain_address))
            category = str(adapted.get("sink_category") or "").lower()
            can_exec = bool(cmd) and poc_build.is_command_category(category)
            recipe = (trigger_recipes.select_recipe_for_queue(recipes, item["queue"])
                      if trigger_recipes is not None else None)
            build_endpoint = endpoint
            request_auth = auth
            recipe_pre_steps = []
            if recipe:
                spec = recipe.get("request") or {}
                build_endpoint = dict(endpoint or {})
                build_endpoint["uri"] = str(spec.get("target") or "")
                if not request_auth:
                    request_auth = spec.get("auth") or auth
                recipe_pre_steps.extend(spec.get("pre_requests") or [])
            item_effect_path = effect_path
            if recipe and not check:
                evidence = recipe.get("evidence") or {}
                marker = str(evidence.get("path") or "")
                if (evidence.get("type") == "marker_file" and marker.startswith("/")
                        and rootfs):
                    item_effect_path = _effect_path(rootfs, marker)
                    # A recipe's explicit marker_file evidence already says
                    # what command side effect to confirm; some GENA chains are
                    # statically labelled bof even though the recipe proves cmd.
                    can_exec = True
            item_search_name = (effect_search
                                if effect_search and not item_effect_path
                                else None)
            caller_companions = {}
            if caller_queue and endpoint.get("resolved_via") == "caller_handler":
                location = ((chain.get("source") or {}).get("location") or {})
                try:
                    from mango.analysis import binary_fields
                    fields = binary_fields.extract_caller_fields(
                        binary, location.get("function_address"),
                        primary=str(adapted.get("source_param") or ""))
                    for name in fields:
                        caller_companions[name] = poc_build._benign_page_value(name)
                    if caller_companions:
                        log(f"    caller companion fields: "
                            f"{sorted(caller_companions)}")
                except Exception:                           # noqa: BLE001
                    caller_companions = {}
            raw_requests = []
            if recipe and trigger_recipes is not None:
                raw_requests = trigger_recipes.raw_http_requests(
                    recipe, item["queue"], host=host, port=effective_port)
                if not raw_requests:
                    raw_requests = trigger_recipes.raw_udp_requests(
                        recipe, item["queue"])
                if not raw_requests:
                    raw_requests = trigger_recipes.raw_lua_requests(
                        recipe, item["queue"])
                if not raw_requests:
                    raw_requests = trigger_recipes.raw_dhmapi_requests(
                        recipe, item["queue"], host=host, port=effective_port)
            if raw_requests:
                raw_requests[0]["sink_category"] = category
                requests = [_with_auth(request, request_auth) for request in raw_requests]
            else:
                companion_fields = _companion_fields_for(
                    page_forms, (build_endpoint or {}).get("uri"),
                    adapted.get("source_param"))
                if caller_companions:
                    companion_fields = {**caller_companions,
                                        **companion_fields}
                guard_companions = _guard_companion_fields(
                    report, str(adapted.get("source_param") or ""),
                    poc_build.channel_of(adapted))
                if guard_companions:
                    companion_fields = {**guard_companions,
                                        **companion_fields}
                requests = [_with_auth(request, request_auth) for request in
                            poc_build.build_requests(adapted, build_endpoint,
                                                     port=effective_port, host=host, cmd=cmd,
                                                     companion_fields=companion_fields,
                                                     short_marker=short_search)]
            item_search_names = [item_search_name] if item_search_name else []
            if (short_search
                    and any(req.get("short_marker") == short_search
                            for req in requests)):
                item_search_names.append(short_search)
            rows = []
            for request_index, request in enumerate(requests[:max_payloads]):
                chain_auth_steps = (
                    list(base_pre_steps)
                    if base_pre_scope != "chain" or request_index == 0
                    else [])
                item_pre_steps = chain_auth_steps + recipe_pre_steps
                if dry_run:
                    row = {"req": request, "result": {"status": "not-run"}}
                    if item_pre_steps:
                        from mango.dynamic import dynamic_pre_requests
                        preview = dynamic_pre_requests.build_requests(
                            {"steps": item_pre_steps}, request,
                            host=host, port=effective_port)
                        row["pre_requests"] = [
                            {"req": item, "result": {"status": "not-run"}}
                            for item in preview
                        ]
                    rows.append(row)
                    continue
                if not label:
                    rows.append({"req": request, "result": {"status": "not-run"}})
                    continue
                if env_broken:
                    rows.append({"req": request, "result": {"status": "env-broken"}})
                    continue
                pre_rows = []
                if item_pre_steps:
                    if session is None:
                        rows.append({"req": request, "pre_requests": pre_rows,
                                     "result": {"status": "no-listener",
                                                "detail": "pre-request sequence needs a shared service session"}})
                        break
                    from mango.dynamic import dynamic_pre_requests
                    setup_requests = dynamic_pre_requests.build_requests(
                        {"steps": item_pre_steps}, request,
                        host=host, port=effective_port)
                    setup_failed = False
                    for pre_index, pre_request in enumerate(setup_requests):
                        pre_request = _with_auth(pre_request, request_auth)
                        log(f"      pre-request {pre_request['method']} {pre_request['path']} … ")
                        pre_result = session.request(pre_request, timeout=timeout)
                        pre_rows.append({"req": pre_request, "result": pre_result})
                        log(f"        pre-request {pre_result.get('status')}")
                        if pre_result.get("status") != "no-crash":
                            # A login POST can legitimately return a challenge
                            # and plant a session cookie; the next auth step in
                            # the accepted sequence may then succeed.  Do not
                            # abort a multi-step auth handshake on that intermediate
                            # result.  The final step still has to pass.
                            if (pre_result.get("status") == "auth-required"
                                    and pre_index < len(setup_requests) - 1):
                                continue
                            failed = dict(pre_result)
                            if failed.get("status") == "crash":
                                failed["status"] = "env-broken"
                            failed["note"] = "pre-request failed before the trigger request"
                            rows.append({"req": request, "pre_requests": pre_rows,
                                         "result": failed})
                            setup_failed = True
                            break
                    if setup_failed:
                        break
                if can_exec:
                    if item_search_names:
                        for name in item_search_names:
                            _remove_named_effects(rootfs, name)
                    elif item_effect_path:
                        try:
                            os.remove(item_effect_path)     # 每条请求前清掉上一轮残留
                        except OSError:
                            pass
                log(f"      {function} · {request['param']}={len(request['value'])}B … ")
                if request.get("protocol") == "dhmapi":
                    if session is None:
                        result = {"status": "no-listener",
                                  "detail": "DHMAPI action needs an external session"}
                    else:
                        identity, blocked = session.identity_check_result()
                        if blocked is not None:
                            result = blocked
                        else:
                            result = run_dhmapi_request(
                                session, request, timeout=timeout, log=log)
                            if identity is not None:
                                result["service_identity"] = identity
                elif request.get("protocol") == "lua":
                    uncovered = None
                    if service_identity_gate or service_identity_record:
                        uncovered = _uncovered_service_identity(
                            "lua", expected_identity)
                    if service_identity_gate:
                        result = {
                            "status": "service-identity-failed",
                            "detail": uncovered["error"],
                            "service_identity": uncovered,
                            "identity_gate": "strict",
                            "resp": "", "resp_len": 0,
                        }
                    else:
                        from mango.dynamic import lua_runner
                        try:
                            result = lua_runner.run_lua_recipe(
                                recipe, rootfs or "", cmd=cmd, timeout=timeout)
                        except Exception as exc:           # noqa: BLE001
                            result = {"status": "no-listener", "detail": str(exc)}
                        if uncovered is not None:
                            result["service_identity"] = uncovered
                elif request.get("protocol") == "udp":
                    uncovered = None
                    if service_identity_gate or service_identity_record:
                        uncovered = _uncovered_service_identity(
                            "udp", expected_identity)
                    if service_identity_gate:
                        result = {
                            "status": "service-identity-failed",
                            "detail": uncovered["error"],
                            "service_identity": uncovered,
                            "identity_gate": "strict",
                            "resp": "", "resp_len": 0,
                        }
                    else:
                        result = run_udp_request(
                            request, timeout=timeout,
                            multicast_interface=multicast_interface)
                        time.sleep(0.5)
                        if uncovered is not None:
                            result["service_identity"] = uncovered
                elif one_shot:
                    result = run_isolated_request(
                        request, runtime, timeout=timeout, host=host,
                        bootstrap_path=bootstrap_path)
                elif session is not None:
                    result = session.request(request, timeout=timeout)
                else:
                    if service_identity_gate:
                        identity = _uncovered_service_identity(
                            "service-session", expected_identity)
                        result = {
                            "status": "service-identity-failed",
                            "detail": ("no shared service session for the "
                                       "listener-identity gate"),
                            "service_identity": identity,
                            "identity_gate": "strict",
                            "resp": "", "resp_len": 0,
                        }
                    else:
                        result = run_request(
                            request, runtime, timeout=timeout, host=host,
                            bootstrap_path=bootstrap_path)
                        if service_identity_record:
                            result["service_identity"] = (
                                _uncovered_service_identity(
                                    "service-session", expected_identity))
                # 命令注入不一定崩，真正的证据是命令的副作用出现了。
                if can_exec:
                    hit = (_wait_any_named_effect(rootfs, item_search_names)
                           if item_search_names else None)
                    if not hit and item_effect_path and _wait_effect(item_effect_path):
                        hit = item_effect_path
                    if hit:
                        result["status"] = "exec-confirmed"
                        result["effect"] = _read_effect(hit)
                if recipe and result.get("status") == "no-crash" and not check:
                    evidence = recipe.get("evidence") or {}
                    if evidence.get("type") == "response_contains":
                        needles = evidence.get("contains") or []
                        if isinstance(needles, str):
                            needles = [needles]
                        haystack = str(result.get("resp_full") or
                                       result.get("resp") or "")
                        if needles and all(str(n) in haystack for n in needles):
                            result["status"] = "observation-confirmed"
                            result["evidence"] = "response_contains"
                            result["evidence_contains"] = list(needles)
                log(f"      {result['status']}"
                    + (f" ({result.get('signal')})" if result.get("signal") else ""))
                row = {"req": request, "result": result}
                if pre_rows:
                    row["pre_requests"] = pre_rows
                rows.append(row)
                if result["status"] in ("crash", "exec-confirmed",
                                        "observation-confirmed"):
                    break                            # 有结论了，不用加码

            # fwmap-latest 的 retry_on_error：命令注入链全部只得到 no-crash 时，
            # 按页面/JS 上的完整字段集把原来的载荷重打一次。handler 在字段不全时
            # 往往回正常页面而不是错误页，所以 force=True 不看错误页特征。
            if (rows and retry_on_error and rootfs and can_exec
                    and label and not dry_run
                    and all(row["result"].get("status") == "no-crash" for row in rows)):
                try:
                    from mango.dynamic import dynamic_retry
                    first = rows[0]
                    retry_chain = dict(adapted)
                    retry_chain["uri"] = str((endpoint or {}).get("uri") or "")
                    plan = dynamic_retry.plan_retry(
                        retry_chain,
                        first["result"].get("resp") or "",
                        str(rootfs),
                        resp_len=first["result"].get("resp_len"),
                        current_fields={},
                        payload_value=first["req"].get("value") or "",
                        force=True,
                        log=log,
                    )
                    if plan:
                        fields = plan.get("fields") or {}
                        log(f"      错误页 → 用页面上的 {len(fields)} 个字段重打")
                        body = urllib.parse.urlencode(fields)
                        retry_headers = {
                            str(key): str(value)
                            for key, value in
                            (first["req"].get("headers") or {}).items()}
                        retry_headers.update({
                            "Host": f"{host}:{effective_port}",
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Content-Length": str(len(body)),
                            "Connection": "close",
                        })
                        req2 = {
                            "method": "POST",
                            "path": plan["uri"],
                            "host": host,
                            "port": effective_port,
                            "headers": retry_headers,
                            "body": body,
                            "param": plan.get("payload_key") or "retry",
                            "value": first["req"].get("value") or "",
                            "function": function,
                        }
                        if item_search_names:
                            for name in item_search_names:
                                _remove_named_effects(rootfs, name)
                        elif item_effect_path:
                            try:
                                os.remove(item_effect_path)
                            except OSError:
                                pass
                        # 重打必须换一个新服务实例；旧会话里的请求状态可能已经坏了。
                        if session is not None and not external_service:
                            try:
                                session.stop()
                            except Exception:       # noqa: BLE001
                                pass
                            session = None
                        if external_service and session is not None:
                            result = session.request(req2, timeout=timeout)
                        else:
                            result = run_isolated_request(
                                req2, runtime, timeout=timeout, host=host,
                                bootstrap_path=bootstrap_path)
                        if can_exec:
                            hit = (_wait_any_named_effect(rootfs, item_search_names)
                                   if item_search_names else None)
                            if not hit and item_effect_path and _wait_effect(item_effect_path):
                                hit = item_effect_path
                            if hit:
                                result["status"] = "exec-confirmed"
                                result["effect"] = _read_effect(hit)
                        head = (result.get("resp") or "").split("\r\n")[0][:40]
                        log(f"      重打结果：{result['status']} "
                            f"{result.get('resp_len')}B {head!r}（body {len(body)}B）")
                        rows.append({"req": req2, "result": result, "retry": True})
                except Exception as exc:          # noqa: BLE001
                    log(f"      [!] 错误页重打失败：{exc}")

            dynamic_rules.annotate_error_page(rows)
            verdict = dynamic_rules.chain_verdict(
                rows, env_broken=env_broken,
                control_status=(control or {}).get("status", ""))
            results.append({
                "chain_index": item["queue"].get("chain_index"),
                "function": function,
                "address": address,
                "endpoint": (build_endpoint or {}).get("uri", ""),
                "recipe_id": recipe.get("id") if recipe else None,
                "request_source": "recipe" if recipe else "generic",
                "source": adapted.get("source_api"),
                "source_param": adapted.get("source_param"),
                "sink": adapted.get("sink"),
                "sink_category": adapted.get("sink_category"),
                "via": adapted.get("via"),
                "verdict": verdict,
                "rows": rows,
            })
            previous_chain_crashed = any(
                (row.get("result") or {}).get("status") == "crash"
                for row in rows)
    finally:
        if session is not None:
            try:
                session.stop()
            except Exception:                           # noqa: BLE001
                pass

    summary = dynamic_rules.summarize(results, control, env_broken)
    result = dict(summary, schema="mango-dynamic/1", results=results,
                  skipped=skipped, control=control,
                  measurements=measurements,
                  generated_at=time.time(), binary=binary)
    if identity_checks:
        result["service_identity_checks"] = identity_checks
    if chain_restarts:
        result["chain_service_restarts"] = chain_restarts
    return result


def _markdown(result: dict) -> str:
    lines = ["# 动态验证（待人工复核）", "",
             f"- 目标：`{result['binary']}`",
             f"- 架构 / 运行时：{result['measurements']['arch'] or '?'} / "
             f"{result['measurements']['runtime'] or '无（只生成 PoC，未执行）'}",
             f"- 端口：{result['measurements']['port']}",
             f"- 对照组：{(result.get('control') or {}).get('status', '未执行')}",
             "",
             "> `no-listener` 表示服务没起来，**不是**「没有漏洞」；",
             "> `no-crash` 只表示这一发没打出崩溃，也不等于安全；",
             "> `auth-required` 表示被登录页/401/403 挡住，请求没进入业务 handler。", ""]
    runtime_hooks = result.get("runtime_hooks") or {}
    if runtime_hooks:
        names = ", ".join(h.get("name", "?") for h in runtime_hooks.get("hooks") or [])
        lines += [f"- Runtime hook: `{names}`；hooked SHA-256 "
                  f"`{runtime_hooks.get('hooked_sha256', '?')}`。"]
    if result.get("env_broken"):
        lines += ["> ⚠ 对照组也崩了：这是环境不完整（缺 NVRAM / 缺设备），"
                  "下面的结果全部只能算「未验证」。", ""]
    skipped = result.get("skipped") or []
    if skipped:
        lines += [f"> 跳过 {len(skipped)} 条配置源链（NVRAM/配置文件无法用 HTTP 请求控制）。", ""]
    for item in result.get("results") or []:
        lines.append(f"## 链 {item['chain_index']} · `{item['function']}` → "
                     f"{item['sink']}[{item['sink_category']}]")
        lines.append("")
        lines.append(f"- 结论：**{dynamic_rules.CHAIN_LABELS.get(item['verdict'], item['verdict'])}**")
        lines.append(f"- 源：{item['source']}({item['source_param']}) · via `{item['via']}`"
                     f" · 端点 `{item['endpoint'] or '(按函数名兜底)'}`")
        lines.append("")
        lines.append("| 载荷 | 结果 | 细节 |")
        lines.append("|---|---|---|")
        for row in item.get("rows") or []:
            request, measured = row["req"], row["result"]
            value = str(request["value"]).replace("|", "/").replace("`", "'")
            preview = value if len(value) <= 28 else f"{value[:14]}…（{len(value)}B）"
            detail = measured.get("detail") or measured.get("stderr", "")[:80] or ""
            code = measured.get("exit")
            if not detail and isinstance(code, int):
                detail = (f"退出码 0x{code & 0xFFFFFFFF:08X}" if code >= 0
                          else f"被信号 {-code} 打死")
            if measured.get("note"):
                detail = (detail + " / " + measured["note"]).strip(" /")
            lines.append(f"| `{request['param']}` = `{preview}` | "
                         f"{dynamic_rules.STATUS_LABELS.get(measured['status'], measured['status'])} | "
                         f"{str(detail).replace('|', '/')} |")
        if item.get("rows"):
            lines += ["", "```", poc_build.render_curl(item["rows"][0]["req"]), "```", ""]
    return "\n".join(lines) + "\n"


def write_outputs(folder, result: dict) -> tuple[Path, Path]:
    folder = Path(folder)
    json_path = folder / "dynamic.json"
    md_path = folder / "dynamic.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(_markdown(result), encoding="utf-8")
    return json_path, md_path


def _dynamic_report_section(result: dict) -> str:
    """Build the dynamic chapter injected into the main Study report.md."""
    measurements = result.get("measurements") or {}
    runtime = measurements.get("runtime")
    executed = bool(runtime) and not measurements.get("dry_run")
    lines = ["<!-- MANGO:DYNAMIC:BEGIN -->",
             "## 动态验证" if executed else "## 动态验证（只生成 PoC，未执行）", ""]
    if not executed:
        lines.append("> 本轮没有启动目标服务；`not-run` 不代表安全。")
    else:
        lines += [
            f"> 运行时 `{runtime}`；控制组 `{(result.get('control') or {}).get('status', '未执行')}`；"
            f"每链最多 {measurements.get('max_payloads')} 个载荷，"
            f"单请求超时 {measurements.get('timeout')}s；"
            f"one_shot={measurements.get('one_shot')}，"
            f"retry_on_error={measurements.get('retry_on_error', False)}。",
        ]
        if result.get("env_broken"):
            lines.append("")
            lines.append("> ⚠ 对照组也崩溃：本轮环境不完整，下面的结论只能算「未验证」。")
        verdict_labels = dynamic_rules.CHAIN_LABELS
        parts = []
        for key, value in (result.get("verdicts") or {}).items():
            if value:
                parts.append(f"{verdict_labels.get(key, key)} {value}")
        lines += [
            "",
            f"- 结论分布：{'，'.join(parts) or '无'}；正向证据 {result.get('positive', 0)} 条。",
            "- 完整载荷、响应和证据文件见 [dynamic.md](dynamic.md) / "
            "[dynamic.json](dynamic.json)。",
            "",
            "| 链 | 函数 | 源参数 | sink | 结论 |",
            "|---:|---|---|---|---|",
        ]
        for item in result.get("results") or []:
            lines.append(
                f"| {item.get('chain_index')} | `{item.get('function')}` | "
                f"{item.get('source_param') or '—'} | "
                f"`{item.get('sink')}[{item.get('sink_category')}]` | "
                f"{verdict_labels.get(item.get('verdict'), item.get('verdict'))} |")
    lines += ["", "<!-- MANGO:DYNAMIC:END -->"]
    return "\n".join(lines)


def attach_to_report(folder, result: dict, json_path: Path, md_path: Path) -> None:
    """把摘要挂回 report.json，并把链级结论写回对应 review。"""
    folder = Path(folder)
    path = folder / "report.json"
    if not path.is_file():
        return
    report = json.loads(path.read_text(encoding="utf-8"))
    verdicts = {item["chain_index"]: item["verdict"] for item in result.get("results") or []}
    for entry in report.get("reviews") or []:
        verdict = verdicts.get(entry.get("chain_index"))
        if verdict:
            entry.setdefault("review", {})["dynamic_verdict"] = verdict
    executed = bool(result["measurements"].get("runtime")) and not \
        result["measurements"].get("dry_run")
    report["dynamic"] = {
        "schema": "mango-dynamic/1",
        "runtime": result["measurements"]["runtime"],
        "counts": result["counts"],
        "verdicts": result["verdicts"],
        "positive": result["positive"],
        "retry_on_error": result["measurements"].get("retry_on_error", False),
        "control": (result.get("control") or {}).get("status") if result.get("control") else None,
        "env_broken": result.get("env_broken", False),
        "measurements": result.get("measurements") or {},
        "chains": [
            {
                "chain_index": item.get("chain_index"),
                "function": item.get("function"),
                "source_param": item.get("source_param"),
                "sink": item.get("sink"),
                "sink_category": item.get("sink_category"),
                "endpoint": item.get("endpoint"),
                "verdict": item.get("verdict"),
                "rows": len(item.get("rows") or []),
                "retried": any(row.get("retry") for row in item.get("rows") or []),
            }
            for item in result.get("results") or []
        ],
        "report_json": str(json_path),
        "report_md": str(md_path),
    }
    if result.get("runtime_hooks"):
        report["dynamic"]["runtime_hooks"] = result["runtime_hooks"]
    report["dynamic_validation"] = "performed" if executed else "not_performed"
    try:
        from mango.rules import triage
        triage_data = triage.build(report)
        report["triage"] = triage_data
        (folder / "triage.json").write_text(
            json.dumps(triage_data, ensure_ascii=False, indent=2), encoding="utf-8")
        triage.write_csv(folder / "triage.csv", triage_data)
    except Exception as exc:                              # noqa: BLE001
        report.setdefault("dynamic", {})["triage_error"] = str(exc)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    md_file = folder / "report.md"
    if md_file.is_file():
        text = md_file.read_text(encoding="utf-8")
        begin = "<!-- MANGO:DYNAMIC:BEGIN -->"
        end = "<!-- MANGO:DYNAMIC:END -->"
        if begin in text and end in text:
            before, rest = text.split(begin, 1)
            text = before + rest.split(end, 1)[1]
        if executed:
            text = text.replace("未执行动态验证", "已执行动态验证（见文末动态章节）")
        md_file.write_text(text.rstrip() + "\n\n" + _dynamic_report_section(result) + "\n",
                           encoding="utf-8")


def run_for_folder(folder, config: dict | None = None, hook_files=None,
                   pre_requests=None, **overrides) -> dict:
    """在已有 study 目录上跑动态验证并落盘。"""
    config = config or {}
    folder = Path(folder)
    report_path = folder / "report.json"
    if not report_path.is_file():
        raise ValueError(f"{folder} 不是 study 运行目录（缺少 report.json）")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    binary = overrides.pop("binary", None) or report.get("binary")
    if not binary:
        raise ValueError("报告里没有二进制路径，请用 --binary 指定")
    if not os.path.isfile(binary):
        raise ValueError(f"二进制不存在：{binary}")
    source_binary = binary
    hook_files = overrides.pop("hook_files", hook_files)
    pre_requests = overrides.pop("pre_requests", pre_requests)
    rootfs = overrides.pop("rootfs", None) or config.get("dyn_rootfs")
    if not rootfs:
        try:
            from mango.analysis import page_endpoint_analysis
            rootfs = page_endpoint_analysis.locate_rootfs(Path(source_binary))
        except Exception:                               # noqa: BLE001
            rootfs = None
    if rootfs is not None:
        # locate_rootfs returns a Path; run_queue stores it in measurements,
        # which must remain JSON-serializable.
        rootfs = str(rootfs)
    if overrides.get("use_recipes") and not hook_files:
        # A recipe may require a provider-specific runtime patch.  The planner
        # sets use_recipes from its matched hints, so apply those declared
        # hooks here just as an explicit --hook-file would.
        from mango.dynamic import trigger_recipes
        wanted_hooks = []
        for item in report.get("dynamic_queue") or []:
            recipe = trigger_recipes.select_recipe_for_queue(
                trigger_recipes.load_recipes(), item)
            for hook in ((recipe or {}).get("request") or {}).get("requires_hooks") or []:
                if hook not in wanted_hooks:
                    wanted_hooks.append(hook)
        if wanted_hooks:
            hook_files = wanted_hooks
    hook_metadata = None
    if hook_files:
        from mango.dynamic import runtime_hook
        hook_metadata = runtime_hook.apply_hooks(
            binary, hook_files, folder / "runtime_hook")
        binary = hook_metadata["hooked_binary"]
        # The report pins the original binary.  The hooked copy is the binary
        # actually executed, so use its hash for the normal stale check.
        report = dict(report, binary_sha256=hook_metadata["hooked_sha256"])
        if rootfs:
            # find_runtime only selects the chroot runtime when the binary path
            # is inside the rootfs. Stage the hooked copy there as well (the
            # original run-dir copy remains the durable evidence).
            stage = Path(rootfs) / "tmp" / "mango-runtime-hook" / Path(source_binary).name
            stage.parent.mkdir(parents=True, exist_ok=True)
            stage.write_bytes(Path(binary).read_bytes())
            os.chmod(stage, 0o755)
            hook_metadata["staged_binary"] = str(stage)
            binary = str(stage)
    host = overrides.pop("host", None) or config.get("dyn_host") or "127.0.0.1"
    bootstrap_path = overrides.pop("bootstrap_path", None) or config.get("dyn_bootstrap")
    result = run_queue(report, binary, rootfs=rootfs, host=host,
                       bootstrap_path=bootstrap_path, pre_requests=pre_requests,
                       **overrides)
    if hook_metadata:
        result["runtime_hooks"] = hook_metadata
    json_path, md_path = write_outputs(folder, result)
    attach_to_report(folder, result, json_path, md_path)
    return result

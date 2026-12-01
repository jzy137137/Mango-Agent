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
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import dynamic_rules
import poc_build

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
            return {"label": f"chroot+{name}", "prefix": ["chroot", root], "env": {},
                    "exe": "/" + rel.replace(os.sep, "/"), "cwd": root,
                    "args": _guess_server_args("/" + rel.replace(os.sep, "/"), rootfs)}

    for candidate in (name, name + "-static", name + ".exe"):
        exe = shutil.which(candidate)
        if exe:
            env = {"QEMU_LD_PREFIX": rootfs} if rootfs else {}
            return {"label": candidate, "prefix": [exe], "env": env,
                    "exe": binary, "cwd": os.path.dirname(binary) or "."}
    return None


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.3):
            return True
    except OSError:
        return False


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


def _popen_kwargs(runtime: dict, port: int) -> dict:
    full_env = dict(os.environ)
    full_env.update(runtime.get("env") or {})
    args = [item.format(port=port) if "{port}" in item else item
            for item in (runtime.get("args") or [])]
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


class ServiceSession:
    """一次启动、多次请求，避免每个请求都重启服务撞端口。"""

    def __init__(self, runtime: dict, port: int = 80, ready_timeout: float = 8.0,
                 log=None):
        self.runtime = runtime
        self.port = port
        self.ready_timeout = ready_timeout
        self.log = log or (lambda *args: None)
        self.proc = None
        self.ok = False
        self.error = ""
        self.label = runtime.get("label", "?")

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

    def start(self) -> bool:
        if self.ok:
            return True
        # 有些服务不看命令行端口（Boa 从 /etc 读配置，固定 80）。
        if self.port != 80 and not _port_open(self.port) and _port_open(80):
            self.log(f"    [!] 服务不听 --port {self.port}，它自己开在 80，改用 80")
            self.port = 80
        kwargs = _popen_kwargs(self.runtime, self.port)
        try:
            self.proc = subprocess.Popen(
                list(self.runtime["prefix"]) + [self.runtime["exe"]] + kwargs.pop("args"),
                **kwargs)
        except Exception as exc:                        # noqa: BLE001
            self.error = f"起不来：{exc}"
            return False

        watch = [self.port]
        args_text = " ".join(self.runtime.get("args") or [])
        if "{port}" not in args_text and self.port != 80:
            watch.append(80)
        deadline = time.time() + self.ready_timeout
        while time.time() < deadline:
            for candidate in watch:
                if _port_open(candidate):
                    if candidate != self.port:
                        self.log(f"    [!] 服务开在 {candidate}，改用 {candidate}")
                        self.port = candidate
                    self.ok = True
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
        if self.proc is not None:
            _kill(self.proc)
            _kill_guest(self.runtime.get("exe", ""))
            self.proc = None
        self.ok = False

    def request(self, request: dict, timeout: float = 8.0) -> dict:
        started = time.time()
        if not self.ok and not self.start():
            return {"status": "no-listener", "detail": self.error,
                    "elapsed": round(time.time() - started, 1)}

        response, sent = b"", False
        try:
            connection = socket.create_connection(
                ("127.0.0.1", request.get("port", self.port)), max(3.0, timeout / 2))
            try:
                connection.sendall(poc_build.render_http(request))
                connection.settimeout(timeout)
                response = connection.recv(4096)
            finally:
                connection.close()
            sent = True
        except OSError:
            sent = True                                 # 发出去后对端没了，也算发过

        # 目标常常是「响应写完/连接断掉」之后才退出，poll 早一拍会误判成没崩。
        if not response and self.proc is not None and self.proc.poll() is None:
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
            elif not _port_open(self.port):
                self.ok = False                         # 单请求型服务，下次重启

        status = dynamic_rules.result_status(crashed=crashed, sent=sent,
                                             text=text, exit_code=code)
        return {"status": status, "exit": code,
                "signal": dynamic_rules.signal_of(text, code) if crashed else "",
                "elapsed": round(time.time() - started, 1),
                "resp": response[:300].decode("latin-1", "replace"),
                "resp_len": len(response), "runtime": self.label,
                "stderr": text[:400]}


def run_request(request: dict, runtime: dict, timeout: float = 8.0,
                ready_timeout: float = 6.0) -> dict:
    """起一次服务、发一个请求、杀掉。起不来如实报 no-listener。"""
    session = ServiceSession(runtime, port=request.get("port", 80),
                             ready_timeout=ready_timeout)
    try:
        if not session.start():
            return {"status": "no-listener", "detail": session.error,
                    "resp": "", "resp_len": 0}
        return session.request(request, timeout=timeout)
    finally:
        session.stop()
        _kill_guest(runtime.get("exe", ""))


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


def _queue_chains(report: dict, only: str | None) -> tuple[list[dict], list[dict]]:
    """从 dynamic_queue / keep 里取待验证的链；配置源无法用 HTTP 控制，跳过。"""
    chains = (report.get("flow") or {}).get("chains") or []
    queue = report.get("dynamic_queue")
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


def run_queue(report: dict, binary: str, *, rootfs: str | None = None,
              port: int = 80, arch: str | None = None, cmd: str | None = None,
              check: str | None = None, auth: str | None = None,
              max_payloads: int = 3, timeout: float = 8.0, dry_run: bool = False,
              one_shot: bool = False, allow_stale: bool = False,
              only: str | None = None, log=print) -> dict:
    """跑一轮动态验证，返回结果（不写文件）。"""
    if type(max_payloads) is not int or max_payloads < 1:
        raise ValueError("max_payloads 必须是正整数")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port 必须在 1..65535")
    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("timeout 必须大于 0")
    binary = str(Path(binary).resolve())
    expected = str(report.get("binary_sha256") or "").lower()
    actual = sha256_file(binary)
    if expected and expected != actual and not allow_stale:
        raise ValueError("二进制哈希与报告不一致：把 A 版本的链打给 B 版本，"
                         "「没崩」会变成最坏的结论。确认后加 --allow-stale")
    selected, skipped = _queue_chains(report, only)
    if not selected:
        if skipped:
            raise ValueError(f"没有可验证的外部输入链；跳过了 {len(skipped)} 条配置源链"
                             "（NVRAM/配置文件无法用 HTTP 请求控制）")
        raise ValueError("dynamic_queue 里没有可验证的 keep 链；先跑 study 并确认 keep 结果")

    arch = arch or guess_arch(binary)
    runtime = find_runtime(arch, rootfs, binary)
    label = runtime["label"] if runtime else None
    measurements = {"arch": arch, "runtime": label, "binary": binary,
                    "binary_sha256": actual, "port": port, "dry_run": dry_run,
                    "max_payloads": max_payloads, "timeout": timeout, "cmd": cmd,
                    "check": check, "one_shot": one_shot, "rootfs": rootfs}

    control = None
    env_broken = False
    session = None
    if label and not dry_run:
        try:
            session = ServiceSession(runtime, port=port, log=log)
            if not session.start():
                log(f"    [!] 服务没起来：{session.error}")
                session = None
        except Exception as exc:                        # noqa: BLE001
            log(f"    [!] 会话启动失败：{exc}")
            session = None
        log("    对照组（无害 GET /）… ")
        if session is not None:
            control = session.request(_with_auth(poc_build.control_request(session.port),
                                                 auth), timeout=timeout)
        else:
            control = {"status": "no-listener", "detail": "服务没起来"}
        log(f"      {control['status']}")
        env_broken = control.get("status") == "crash"
        if env_broken:
            log("[!] 对照组也崩了 —— 这是环境问题（缺 NVRAM/缺设备），不是漏洞；"
                "下面全部按「未验证」算")

    effect_path = _effect_path(rootfs, check) if check else None
    effective_port = session.port if session is not None else port
    results = []
    try:
        for item in selected:
            chain = item["chain"]
            function = str(item["queue"].get("function") or report.get("function") or "")
            address = str(item["queue"].get("address") or report.get("address") or "")
            endpoint = poc_build.endpoint_for(report.get("endpoints") or [],
                                              function, address)
            adapted = poc_build.adapt_chain(chain, function, address,
                                            page_params=(endpoint or {}).get("params"))
            category = str(adapted.get("sink_category") or "").lower()
            can_exec = bool(cmd) and category in ("ci", "cmd")
            requests = [_with_auth(request, auth) for request in
                        poc_build.build_requests(adapted, endpoint, port=effective_port,
                                                 cmd=cmd)]
            rows = []
            for request in requests[:max_payloads]:
                if dry_run or not label:
                    rows.append({"req": request, "result": {"status": "not-run"}})
                    continue
                if env_broken:
                    rows.append({"req": request, "result": {"status": "env-broken"}})
                    continue
                if can_exec and effect_path:
                    try:
                        os.remove(effect_path)          # 每条请求前清掉上一轮残留
                    except OSError:
                        pass
                log(f"      {function} · {request['param']}={len(request['value'])}B … ")
                if one_shot:
                    result = run_request(request, runtime, timeout=timeout)
                elif session is not None:
                    result = session.request(request, timeout=timeout)
                else:
                    result = run_request(request, runtime, timeout=timeout)
                # 命令注入不一定崩，真正的证据是命令的副作用出现了。
                if can_exec and effect_path and os.path.exists(effect_path):
                    result["status"] = "exec-confirmed"
                    result["effect"] = _read_effect(effect_path)
                log(f"      {result['status']}"
                    + (f" ({result.get('signal')})" if result.get("signal") else ""))
                rows.append({"req": request, "result": result})
                if result["status"] in ("crash", "exec-confirmed"):
                    break                            # 有结论了，不用加码

            dynamic_rules.annotate_error_page(rows)
            verdict = dynamic_rules.chain_verdict(
                rows, env_broken=env_broken,
                control_status=(control or {}).get("status", ""))
            results.append({
                "chain_index": item["queue"].get("chain_index"),
                "function": function,
                "address": address,
                "endpoint": (endpoint or {}).get("uri", ""),
                "source": adapted.get("source_api"),
                "source_param": adapted.get("source_param"),
                "sink": adapted.get("sink"),
                "sink_category": adapted.get("sink_category"),
                "via": adapted.get("via"),
                "verdict": verdict,
                "rows": rows,
            })
    finally:
        if session is not None:
            try:
                session.stop()
            except Exception:                           # noqa: BLE001
                pass

    summary = dynamic_rules.summarize(results, control, env_broken)
    return dict(summary, schema="mango-dynamic/1", results=results, skipped=skipped,
                control=control, measurements=measurements,
                generated_at=time.time(), binary=binary)


def _markdown(result: dict) -> str:
    lines = ["# 动态验证（待人工复核）", "",
             f"- 目标：`{result['binary']}`",
             f"- 架构 / 运行时：{result['measurements']['arch'] or '?'} / "
             f"{result['measurements']['runtime'] or '无（只生成 PoC，未执行）'}",
             f"- 端口：{result['measurements']['port']}",
             f"- 对照组：{(result.get('control') or {}).get('status', '未执行')}",
             "",
             "> `no-listener` 表示服务没起来，**不是**「没有漏洞」；",
             "> `no-crash` 只表示这一发没打出崩溃，也不等于安全。", ""]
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
    report["dynamic"] = {
        "schema": "mango-dynamic/1",
        "runtime": result["measurements"]["runtime"],
        "counts": result["counts"],
        "verdicts": result["verdicts"],
        "positive": result["positive"],
        "control": (result.get("control") or {}).get("status") if result.get("control") else None,
        "env_broken": result.get("env_broken", False),
        "report_json": str(json_path),
        "report_md": str(md_path),
    }
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


def run_for_folder(folder, config: dict | None = None, **overrides) -> dict:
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
    rootfs = overrides.pop("rootfs", None) or config.get("dyn_rootfs")
    if not rootfs:
        try:
            import page_endpoint_analysis
            rootfs = page_endpoint_analysis.locate_rootfs(Path(binary))
        except Exception:                               # noqa: BLE001
            rootfs = None
    result = run_queue(report, binary, rootfs=rootfs, **overrides)
    json_path, md_path = write_outputs(folder, result)
    attach_to_report(folder, result, json_path, md_path)
    return result

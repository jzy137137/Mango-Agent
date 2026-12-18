"""BOF exact offset / return-address control via gdb + qemu-user ``-g``.

This is the Mango counterpart of fwmap-latest's exploit offset probe.  It is
additive: the existing ``dynamic_bof`` threshold probe remains the default.
Only a verified cyclic pattern overlapping PC (or the link/return-address
register) is reported; finding the offset is not a shell and not a complete
exploit.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from mango.dynamic import dynamic_bof
from mango.dynamic import dynamic_runner
from mango.dynamic import poc_build

ALPHABET = dynamic_bof.ALPHABET
_PATTERN = dynamic_bof.cyclic(1 << 16)

GDB_ARCH = {
    "mips": "mips", "mips32": "mips", "mipsbe": "mips",
    "mipsel": "mips", "mipsle": "mips",
    "arm": "arm", "armel": "arm", "armeb": "arm",
    "aarch64": "aarch64", "x86": "i386", "i386": "i386",
    "x86_64": "i386:x86-64", "ppc": "powerpc:common",
    "powerpc": "powerpc:common",
}
BIG_ENDIAN = {"mips", "mips32", "mipsbe", "armeb", "ppc", "powerpc"}
LINK_REGISTER = {
    "mips": "ra", "mips32": "ra", "mipsbe": "ra",
    "mipsel": "ra", "mipsle": "ra",
    "arm": "lr", "armel": "lr", "armeb": "lr",
    "aarch64": "x30",
}


def offset_of(value: int) -> int | None:
    """Map a crashed register value back to its cyclic pattern offset."""
    if not value:
        return None
    for order in ("little", "big"):
        frag = (value & 0xFFFFFFFF).to_bytes(4, order).decode("latin-1")
        if all(ch in ALPHABET for ch in frag):
            index = _PATTERN.find(frag)
            if index >= 0:
                return index
    return None


def registers(text: str) -> dict[str, int]:
    """Parse ``info registers`` output."""
    out = {}
    for line in text.splitlines():
        match = re.match(r"\s*([a-z][a-z0-9]{0,7})\s+(0x[0-9a-fA-F]+|\d+)", line)
        if match:
            try:
                out[match.group(1)] = int(match.group(2), 0)
            except ValueError:
                continue
    return out


def find_gdb() -> str | None:
    for name in ("gdb-multiarch", "mips-linux-gnu-gdb", "arm-linux-gnueabi-gdb",
                 "gdb"):
        exe = shutil.which(name)
        if exe:
            return exe
    return None


def gdb_settings(arch: str) -> tuple[str, str]:
    key = (arch or "").lower()
    return GDB_ARCH.get(key, ""), ("big" if key in BIG_ENDIAN else "little")


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _q(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _kill(proc) -> None:
    try:
        if proc is not None and proc.poll() is None:
            if hasattr(os, "killpg"):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        if proc is not None:
            proc.wait(timeout=3)
    except Exception:                                      # noqa: BLE001
        pass


def _bootstrap(host: str, port: int, path: str, timeout: float) -> tuple[bool, str, str]:
    """Return (service_ready, cookie, error) from one bootstrap GET."""
    connection = http.client.HTTPConnection(host, int(port), timeout=timeout)
    try:
        connection.request("GET", path, headers={"Connection": "close"})
        response = connection.getresponse()
        response.read(256)
        pairs = []
        for header in response.msg.get_all("Set-Cookie") or []:
            pair = header.split(";", 1)[0].strip()
            if "=" in pair:
                pairs.append(pair)
        return True, "; ".join(pairs), ""
    except Exception as exc:                              # noqa: BLE001
        return False, "", f"{type(exc).__name__}: {exc}"
    finally:
        connection.close()


def _wait_service(host: str, port: int, bootstrap_path: str | None,
                  timeout: float, gdb_proc) -> tuple[bool, str, str]:
    deadline = time.time() + timeout
    last_error = ""
    while time.time() < deadline:
        if gdb_proc.poll() is not None:
            return False, "", "gdb exited before the service became ready"
        if bootstrap_path:
            ready, cookie, error = _bootstrap(
                host, port, bootstrap_path, timeout=min(1.5, max(0.2, deadline - time.time())))
            if ready:
                return True, cookie, ""
            last_error = error
        elif dynamic_runner._port_open(port, host):
            return True, "", ""
        time.sleep(0.15)
    return False, "", last_error or "service did not become reachable"


def _send_payload(request: dict, host: str, port: int, cookie: str,
                  timeout: float) -> tuple[bool, str]:
    headers = dict(request.get("headers") or {})
    if cookie:
        headers["Cookie"] = cookie
    rendered = dict(request)
    rendered["headers"] = headers
    raw = poc_build.render_http(rendered)
    sock = None
    try:
        sock = socket.create_connection((host, int(port)), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(raw)
        try:
            sock.recv(128)
        except OSError:
            pass
        return True, ""
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        if sock is not None:
            sock.close()


def prepare_runtime(arch: str, rootfs: str, binary: str) -> tuple[dict | None, str]:
    """Put static qemu inside the rootfs so ``qemu -g`` can run in chroot."""
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return None, "偏移探测需要 root（chroot + qemu -g）"
    key = (arch or "").lower()
    qemu_name = dynamic_runner.ARCH_QEMU.get(key)
    if not qemu_name:
        return None, f"不支持的架构：{arch or '未知'}"
    host_qemu = shutil.which(qemu_name) or shutil.which(qemu_name + "-static")
    if not host_qemu:
        return None, f"没有 {qemu_name}-static"
    root = Path(rootfs).resolve()
    target = Path(binary).resolve()
    try:
        rel = target.relative_to(root)
    except ValueError:
        return None, "目标程序必须位于 rootfs 内"
    guest_qemu = root / ".mango_qemu"
    try:
        shutil.copy2(host_qemu, guest_qemu)
        guest_qemu.chmod(0o755)
    except OSError as exc:
        return None, f"无法把 qemu 放入 rootfs：{exc}"
    return {
        "label": f"qemu-gdb+{qemu_name}",
        "root": str(root), "qemu": str(guest_qemu),
        "guest_qemu": "/.mango_qemu",
        "guest_bin": "/" + rel.as_posix(), "host_qemu": host_qemu,
    }, ""


def _gdb_commands(gdb: str, gport: int, arch: str) -> list[str]:
    gdb_arch, endian = gdb_settings(arch)
    args = [gdb, "-batch", "-nx", "-ex", "set confirm off"]
    if gdb_arch:
        args += ["-ex", f"set architecture {gdb_arch}"]
    args += [
        "-ex", f"set endian {endian}",
        "-ex", f"target remote :{gport}",
        "-ex", "set pagination off",
        "-ex", "continue",
        "-ex", "info registers",
        "-ex", "kill",
    ]
    return args


def _run_one(runtime: dict, make_request, length: int, *, gdb_exe: str,
             arch: str, host: str, port: int, bootstrap_path: str | None,
             timeout: float, ready_timeout: float, startup_delay: float,
             startup_args: list[str], log=print) -> dict:
    pattern = dynamic_bof.cyclic(length)
    request = make_request(pattern)
    gport = _free_port()
    gdb_dir = tempfile.mkdtemp(prefix="mango-bof-")
    gdb_out = os.path.join(gdb_dir, "gdb.txt")
    qemu_out = os.path.join(gdb_dir, "qemu.txt")
    qemu_proc = None
    gdb_proc = None
    log(f"    长度 {length:>5} · 起 qemu（gdb :{gport}）…")
    cmd = ["chroot", runtime["root"], runtime["guest_qemu"], "-g", str(gport),
           runtime["guest_bin"]] + list(startup_args)
    try:
        with open(qemu_out, "wb") as qemu_file:
            qemu_proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=qemu_file,
                stderr=subprocess.STDOUT, cwd=runtime["root"],
                start_new_session=True)
            time.sleep(startup_delay)
            if qemu_proc.poll() is not None:
                return {"length": length, "sent": False, "crashed": False,
                        "error": "qemu exited before gdb connected",
                        "qemu_tail": _tail(qemu_out)}
            gargs = _gdb_commands(gdb_exe, gport, arch)
            run_argv = gargs
            if shutil.which("script"):
                shell_cmd = " ".join(_q(item) for item in gargs)
                run_argv = ["script", "-qec", shell_cmd, "/dev/null"]
            with open(gdb_out, "wb") as gdb_file:
                gdb_proc = subprocess.Popen(
                    run_argv, stdin=subprocess.DEVNULL, stdout=gdb_file,
                    stderr=subprocess.STDOUT, start_new_session=True)
                ready, cookie, ready_error = _wait_service(
                    host, port, bootstrap_path, ready_timeout, gdb_proc)
                if not ready:
                    return {"length": length, "sent": False, "crashed": False,
                            "error": ready_error, "gdb_tail": _tail(gdb_out),
                            "qemu_tail": _tail(qemu_out)}
                sent, send_error = _send_payload(
                    request, host, port, cookie, timeout)
                if gdb_proc.poll() is None:
                    try:
                        gdb_proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        _kill(gdb_proc)
                text = _tail(gdb_out, max_bytes=300_000)
                regs = registers(text)
                pc = regs.get("pc", 0)
                link_name = LINK_REGISTER.get((arch or "").lower(), "")
                link = regs.get(link_name, 0) if link_name else 0
                offset_pc = offset_of(pc)
                offset_link = offset_of(link) if link_name else None
                result = {
                    "length": length, "sent": sent, "sent_error": send_error,
                    "crashed": "SIGSEGV" in text.upper(),
                    "pc": pc, "link_register": link_name, "link": link,
                    "offset_pc": offset_pc, "offset_link": offset_link,
                }
                if not offset_link and regs.get("ra"):
                    # Compatibility/reporting for MIPS-like targets.
                    result["ra"] = regs.get("ra")
                    result["offset_ra"] = offset_of(regs["ra"])
                if not text:
                    result["error"] = "没有拿到 gdb 输出"
                return result
    finally:
        _kill(gdb_proc)
        _kill(qemu_proc)
        try:
            qemu_tail = _tail(qemu_out)
            gdb_tail = _tail(gdb_out)
            shutil.rmtree(gdb_dir, ignore_errors=True)
        except OSError:
            pass


def _tail(path: str, max_bytes: int = 1200) -> str:
    try:
        with open(path, "rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - max_bytes))
            return stream.read().decode("utf-8", "replace")
    except OSError:
        return ""


def probe(runtime: dict, make_request, lengths: list[int], *,
          host: str = "127.0.0.1", port: int = 80,
          bootstrap_path: str | None = None, arch: str = "armel",
          timeout: float = 8.0, ready_timeout: float = 10.0,
          startup_delay: float = 0.8, startup_args: list[str] | None = None,
          log=print) -> dict:
    gdb_exe = find_gdb()
    if not gdb_exe:
        return {"ok": False, "reason": "没有 gdb-multiarch（apt install gdb-multiarch）"}
    results = []
    for length in lengths:
        result = _run_one(
            runtime, make_request, int(length), gdb_exe=gdb_exe, arch=arch,
            host=host, port=port, bootstrap_path=bootstrap_path,
            timeout=timeout, ready_timeout=ready_timeout,
            startup_delay=startup_delay, startup_args=startup_args or [],
            log=log)
        results.append(result)
        log(f"          pc={result.get('pc', 0):#010x} "
            f"{result.get('link_register') or 'link'}="
            f"{result.get('link', 0):#010x} "
            f"offset(pc)={result.get('offset_pc')} "
            f"offset(link)={result.get('offset_link')}")
        if result.get("offset_pc") is not None or result.get("offset_link") is not None:
            break
    return {"ok": True, "results": results}


def verdict(probe_result: dict) -> str:
    if not probe_result.get("ok"):
        return probe_result.get("reason", "没跑成")
    hits = [row for row in probe_result.get("results") or []
            if row.get("offset_pc") is not None or row.get("offset_link") is not None]
    if not hits:
        return "没拿到可控证据（可能没打中、被截断、或有长度校验）"
    row = hits[0]
    pieces = []
    if row.get("offset_pc") is not None:
        pieces.append(f"PC 被 cyclic 载荷覆盖，偏移 {row['offset_pc']}")
    if row.get("offset_link") is not None:
        pieces.append(f"{row.get('link_register') or 'link'}（返回地址寄存器）"
                      f"被 cyclic 载荷覆盖，偏移 {row['offset_link']}")
    return f"长度 {row.get('length')} 时：" + "；".join(pieces)


def _context(folder: Path, binary: str | None, rootfs: str | None,
             arch: str | None) -> tuple[dict, str, str, str]:
    report_path = folder / "report.json"
    if not report_path.is_file():
        raise ValueError(f"{folder} 不是 study 运行目录（缺少 report.json）")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    binary_value = str(Path(binary).resolve()) if binary else report.get("binary")
    if not binary_value or not Path(binary_value).is_file():
        raise ValueError("二进制不存在；请用 --binary 指定")
    expected = str(report.get("binary_sha256") or "").lower()
    actual = dynamic_runner.sha256_file(binary_value)
    if expected and expected != actual:
        raise ValueError("二进制哈希与报告不一致；确认目标后再跑偏移探测")
    if not rootfs:
        try:
            from mango.analysis import page_endpoint_analysis
            located = page_endpoint_analysis.locate_rootfs(Path(binary_value))
            rootfs = str(located) if located else None
        except Exception:                                  # noqa: BLE001
            rootfs = None
    if not rootfs or not Path(rootfs).is_dir():
        raise ValueError("偏移探测需要 rootfs")
    arch = arch or dynamic_runner.guess_arch(binary_value)
    return report, binary_value, str(Path(rootfs).resolve()), str(arch)


def run_for_folder(folder, *, binary: str | None = None, rootfs: str | None = None,
                   arch: str | None = None, port: int = 80,
                   host: str = "127.0.0.1", bootstrap_path: str | None = None,
                   only: str | None = None, lengths: list[int] | None = None,
                   timeout: float = 8.0, ready_timeout: float = 10.0,
                   startup_delay: float = 0.8, log=print) -> dict:
    folder = Path(folder)
    report, binary, rootfs, arch = _context(folder, binary, rootfs, arch)
    selected = dynamic_bof._bof_chains(report, only)
    if not selected:
        raise ValueError("没有可跑的 BOF 链；请检查 dynamic_queue 或 --only")
    runtime, reason = prepare_runtime(arch, rootfs, binary)
    if not runtime:
        raise ValueError(reason)
    gdb_exe = find_gdb()
    if not gdb_exe:
        raise ValueError("没有 gdb-multiarch（apt install gdb-multiarch）")
    base_runtime = dynamic_runner.find_runtime(arch, rootfs, binary)
    startup_args = (base_runtime or {}).get("args") or []
    use_lengths = [int(item) for item in (lengths or [64, 128, 256, 512, 768, 896,
                                                      1024, 1536, 2048, 3072, 4096])]
    rows = []
    for item, adapted, endpoint in selected:
        function = adapted.get("function") or ""
        base = poc_build.build_requests(adapted, endpoint, port=port, host=host)[0]
        log(f"\n[*] {function} → {adapted.get('sink')} "
            f"参数 {adapted.get('source_param')}")
        probe_result = probe(
            runtime, lambda pattern: dynamic_bof._with_pattern(base, pattern),
            use_lengths, host=host, port=port, bootstrap_path=bootstrap_path,
            arch=arch, timeout=timeout, ready_timeout=ready_timeout,
            startup_delay=startup_delay, startup_args=startup_args, log=log)
        text = verdict(probe_result)
        log(f"[+] {text}")
        rows.append({
            "chain_index": item.get("chain_index"),
            "function": function, "source_param": adapted.get("source_param"),
            "sink": adapted.get("sink"),
            "sink_category": adapted.get("sink_category"),
            "endpoint": (endpoint or {}).get("uri", ""),
            "base_request": base, "verdict": text,
            "results": probe_result.get("results") or [],
            "error": probe_result.get("reason", ""),
        })
        if any(row.get("offset_pc") is not None or row.get("offset_link") is not None
               for row in probe_result.get("results") or []):
            break
    summary = {
        "schema": "mango-bof-offset/1", "mode": "gdb-cyclic",
        "binary": binary, "binary_sha256": dynamic_runner.sha256_file(binary),
        "rootfs": rootfs, "arch": arch, "runtime": runtime.get("label"),
        "gdb": gdb_exe, "host": host, "port": port,
        "bootstrap_path": bootstrap_path,
        "lengths": use_lengths, "timeout": timeout,
        "ready_timeout": ready_timeout, "results": rows,
        "generated_at": time.time(),
        "note": "只证明 PC 或返回地址寄存器被 cyclic 载荷覆盖；"
                "拿到偏移不等于已获得 shell，还缺跳板/栈地址/NX/ASLR 情报。",
    }
    json_path = folder / "bof-offset.json"
    md_path = folder / "bof-offset.md"
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    lines = ["# BOF 精确偏移 / 返回地址可控性", "",
             f"- 目标：`{binary}`",
             f"- 架构 / 运行时：{arch} / {runtime.get('label')}",
             f"- gdb：`{gdb_exe}`", "",
             "> 只有 PC 或返回地址寄存器被 cyclic 载荷里的片段覆盖才算命中。",
             "> 偏移命中不等于拿到 shell，也不等于完成漏洞利用。", ""]
    for row in rows:
        lines += [f"## `{row['function']}`", "", f"**结论：{row['verdict']}**", ""]
        if row["results"]:
            lines += ["| 载荷长度 | sent | crashed | pc | link/ra | offset(pc) | offset(link/ra) |",
                      "|---:|---|---|---|---|---|---|"]
            for item in row["results"]:
                link = item.get("link", item.get("ra"))
                lines.append(
                    f"| {item.get('length')} | {item.get('sent')} | "
                    f"{item.get('crashed')} | {item.get('pc', 0):#010x} | "
                    f"{link or 0:#010x} | {item.get('offset_pc')} | "
                    f"{item.get('offset_link', item.get('offset_ra'))} |")
            lines.append("")
        if row.get("error"):
            lines += [f"- 错误：{row['error']}", ""]
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary["report_json"] = str(json_path)
    summary["report_md"] = str(md_path)
    return summary

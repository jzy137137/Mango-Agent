"""Support-profile login request and system-log observation.

This is an additive dynamic-observation mode.  A profile may declare a login
form, one or more auxiliary collectors (for example syslogd), and a log source.
We execute the login once with a per-run, non-sensitive probe password, verify
that the same logging channel was live before and after the request, then
classify only the lines written in the operation window.  A zero-event answer
is only allowed when the channel self-check passed and the window is complete.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

from mango.dynamic import dynamic_runner
from mango.observation import profile_prepare
from mango.observation import redaction

READ_LIMIT = 64 * 1024
MARKER_LIMIT = 16 * 1024
OBSERVATIONS_DIR = Path(__file__).resolve().parents[2] / "data" / "observations"
DEFAULT_FIELDS = ("login_pass", "password", "passwd", "admin_password")

_VALUE = r'(?P<value>"[^"]*"|\'[^\']*\'|\S+)'


def _subst(value, mapping):
    if isinstance(value, str):
        for key, replacement in mapping.items():
            value = value.replace("{" + key + "}", str(replacement))
        return value
    if isinstance(value, list):
        return [_subst(item, mapping) for item in value]
    if isinstance(value, dict):
        return {key: _subst(item, mapping) for key, item in value.items()}
    return value


def load_observations(folder=None) -> list[dict]:
    directory = Path(folder) if folder else OBSERVATIONS_DIR
    out: list[dict] = []
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("profile"):
            data["_path"] = str(path)
            out.append(data)
    return out


def find_login_observation(profile_name, *, sha256=None, observations=None,
                           folder=None, observation_id=None) -> dict | None:
    wanted_id = str(observation_id or "")
    items = observations if observations is not None else load_observations(folder)
    for item in items:
        if wanted_id and str(item.get("id") or "") != wanted_id:
            continue
        if str(item.get("profile") or "") != str(profile_name or ""):
            continue
        operation = item.get("operation") or {}
        log = item.get("log") or {}
        if not operation or not log:
            continue
        if str(operation.get("kind") or "login") != "login":
            continue
        expected = str(item.get("sha256") or "").lower()
        if sha256 and expected and expected != str(sha256).lower():
            continue
        return item
    return None


def fallback_observation(profile: dict) -> dict:
    auth = profile.get("auth") or {}
    collect = profile.get("collect") or {}
    source = ""
    for key in ("files", "create"):
        values = [str(item) for item in (collect.get(key) or []) if item]
        if values:
            source = values[0]
            break
    model = ((profile.get("firmware") or {}).get("model")
             or profile.get("display") or profile.get("name") or "")
    return {
        "schema": 2,
        "id": f"obs-{profile.get('name') or 'profile'}-login",
        "title": f"{model} 登录请求与系统日志",
        "profile": profile.get("name") or "",
        "operation": {
            "kind": "login",
            "path": auth.get("path") or "/login.cgi",
            "success_marker": auth.get("success_marker") or "index.asp",
        },
        "log": {
            "source": source,
            "fields": list(DEFAULT_FIELDS),
            "collector_markers": [],
            "selfcheck_required": bool((collect.get("selfcheck") or {}).get("binary")),
        },
        "coverage": "",
    }


def new_tokens() -> tuple[str, str]:
    session = secrets.token_hex(6).upper()
    return f"MANGO-{session}", f"MANGOCHK-CH-{session}"


def _runtime_environment(runtime: dict) -> dict:
    env = dict(os.environ)
    env.update(runtime.get("env") or {})
    return env


def _runtime_cwd(runtime: dict) -> str:
    return str(runtime.get("cwd") or ".")


def _tail(path: str | Path, limit: int = 1024) -> str:
    try:
        data = Path(path).read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("latin-1", "replace")


def start_collectors(rootfs, profile: dict, arch: str) -> list[dict]:
    """Start profile-declared auxiliary collectors without waiting on ports."""
    collect = profile.get("collect") or {}
    specs = [item for item in (collect.get("start") or [])
             if isinstance(item, dict) and item.get("binary")]
    out: list[dict] = []
    for index, spec in enumerate(specs):
        binary = "/" + str(spec["binary"]).lstrip("/")
        args = [str(item) for item in (spec.get("args") or [])]
        item = {
            "binary": binary, "args": args, "cmd": " ".join([binary] + args),
            "wait": float(spec.get("wait") or 0.5), "pid": None,
            "exit": None, "alive": None, "error": None, "out": "",
        }
        log_handle = None
        try:
            host_binary = Path(rootfs) / binary.lstrip("/")
            runtime = dynamic_runner.find_runtime(
                arch, str(rootfs), str(host_binary))
            if not runtime:
                raise RuntimeError("没有可用的目标运行时")
            argv = dynamic_runner.runtime_command(runtime, args)
            descriptor, name = tempfile.mkstemp(prefix="mango-collector-",
                                                suffix=".log")
            os.close(descriptor)
            log_path = Path(name)
            log_handle = log_path.open("wb")
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=log_handle,
                stderr=subprocess.STDOUT, env=_runtime_environment(runtime),
                cwd=_runtime_cwd(runtime), start_new_session=True,
                preexec_fn=(dynamic_runner._child_limits
                            if os.name == "posix" else None))
            log_handle.close()
            log_handle = None
            item.update(pid=proc.pid, alive=True)
            item["_proc"] = proc
            item["_runtime"] = runtime
            item["_log_path"] = log_path
        except Exception as exc:                              # noqa: BLE001
            item["error"] = f"{type(exc).__name__}: {exc}"[:200]
            if log_handle is not None:
                try:
                    log_handle.close()
                except OSError:
                    pass
        out.append(item)
        time.sleep(item["wait"])
    return out


def _public_collector(item: dict) -> dict:
    return {
        "binary": item.get("binary") or "",
        "cmd": item.get("cmd") or "",
        "exit": item.get("exit"),
        "alive": item.get("alive"),
        "error": item.get("error") or None,
        "out": (item.get("out") or "")[-400:],
    }


def stop_collectors(items: list[dict]) -> None:
    for item in items or []:
        proc = item.get("_proc")
        if proc is not None:
            try:
                if proc.poll() is None:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except OSError:
                        proc.kill()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                item["exit"] = proc.returncode
                item["alive"] = proc.poll() is None
            except Exception:                                  # noqa: BLE001
                item["alive"] = False
        log_path = item.get("_log_path")
        if log_path:
            item["out"] = _tail(log_path)
            try:
                Path(log_path).unlink()
            except OSError:
                pass
        runtime = item.get("_runtime") or {}
        exe = runtime.get("exe")
        if exe:
            try:
                dynamic_runner._kill_guest(str(exe))
            except Exception:                                  # noqa: BLE001
                pass
        item["_proc"] = None


def _selfcheck_summary(cfg: dict, phase: str) -> dict:
    return {
        "configured": bool(cfg and cfg.get("binary")),
        "phase": phase,
        "marker": "",
        "cmd": "",
        "exit": None,
        "error": None,
        "out": "",
    }


def run_selfcheck(rootfs, profile: dict, arch: str, channel_base: str,
                  phase: str, *, timeout: float = 8.0) -> dict:
    """Write one non-sensitive control record through the declared channel."""
    cfg = ((profile.get("collect") or {}).get("selfcheck") or {})
    info = _selfcheck_summary(cfg, phase)
    if not info["configured"]:
        info["error"] = "档案没有声明采集通道自检"
        return info
    marker = f"{channel_base}-{phase.upper()}"
    args = [_subst(item, {"token": marker}) for item in (cfg.get("args") or [])]
    info["marker"] = marker
    binary = "/" + str(cfg["binary"]).lstrip("/")
    info["cmd"] = " ".join([binary] + [str(item) for item in args])
    try:
        host_binary = Path(rootfs) / binary.lstrip("/")
        runtime = dynamic_runner.find_runtime(
            arch, str(rootfs), str(host_binary))
        if not runtime:
            raise RuntimeError("没有可用的目标运行时")
        argv = dynamic_runner.runtime_command(runtime, args)
        completed = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=float(cfg.get("timeout") or timeout),
            env=_runtime_environment(runtime), cwd=_runtime_cwd(runtime))
        info["exit"] = completed.returncode
        info["out"] = (completed.stdout or b"")[-400:].decode(
            "latin-1", "replace")
        if completed.returncode:
            info["error"] = f"自检命令退出码 {completed.returncode}"
    except subprocess.TimeoutExpired:
        info["error"] = "自检命令超时"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"[:200]
    time.sleep(float(cfg.get("wait") or 0.5))
    return info


def _connection_error(exc: Exception) -> str:
    if isinstance(exc, socket.timeout) or "timed out" in str(exc).lower():
        return "timeout"
    if isinstance(exc, (ConnectionRefusedError, ConnectionResetError)):
        return type(exc).__name__
    return f"{type(exc).__name__}: {exc}"[:160]


def login_request(host: str, port: int, auth: dict, probe: str,
                  *, timeout: float = 8.0) -> dict:
    """Perform the profile's simple base64-login form once.

    The credentials are never returned.  A response that lacks the configured
    success marker is reported as "request completed, authentication not
    confirmed", not as proof that the request failed or succeeded.
    """
    auth = _subst(dict(auth or {}), {"probe": probe})
    landing = str(auth.get("landing") or "/")
    marker = str(auth.get("success_marker") or "index.asp")
    path = str(auth.get("path") or "/login.cgi")
    info = {
        "requested": True, "ok": False, "stage": "landing",
        "started": time.time(), "finished": None, "error": None,
        "status": None, "bytes": 0, "cookie": False, "graph_id": False,
        "path": path, "success_marker": marker,
    }
    conn = None
    try:
        conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
        conn.request("GET", landing)
        response = conn.getresponse()
        page = response.read(MARKER_LIMIT)
        conn.close()
        conn = None
        pattern = auth.get("graph_id_regex") or \
            r'name="graph_id" value="([^"]*)"'
        found = re.search(pattern.encode(), page)
        graph_id = found.group(1).decode("latin-1") if found else ""
        info["graph_id"] = bool(graph_id)
        form = {
            "html_response_page": auth.get("response_page") or "login.asp",
            "login_name": base64.b64encode(
                str(auth.get("username") or "").encode()).decode(),
            "login_pass": base64.b64encode(
                str(auth.get("password") or "").encode()).decode(),
            "graph_id": graph_id,
            "graph_code": "",
        }
        form.update(auth.get("extra_fields") or {})
        info["stage"] = "post"
        conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
        conn.request(
            "POST", path, body=urllib.parse.urlencode(form),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        body = response.read(MARKER_LIMIT).decode("latin-1", "replace")
        response_headers = response.getheaders()
        conn.close()
        conn = None
        info.update(
            status=response.status, bytes=len(body),
            cookie=any(key.lower() == "set-cookie"
                       for key, _value in response_headers),
        )
        info["stage"] = "verify"
        info["ok"] = marker in body
        info["error"] = None if info["ok"] else f"响应里没有 {marker}"
    except (socket.timeout, OSError, http.client.HTTPException) as exc:
        info["error"] = _connection_error(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
        info["finished"] = time.time()
    return info


def _log_source(collect_cfg: dict | None, observation_def: dict | None) -> str:
    log_cfg = (observation_def or {}).get("log") or {}
    source = str(log_cfg.get("source") or "")
    if source:
        return source
    for key in ("files", "create"):
        for item in (collect_cfg or {}).get(key) or []:
            if item:
                return str(item)
    return ""


def snapshot_log_sizes(rootfs, collect_cfg: dict | None,
                       observation_def: dict | None = None) -> dict[str, int]:
    source = _log_source(collect_cfg, observation_def)
    if not source:
        return {}
    try:
        path = profile_prepare.resolve_path(rootfs, source)
        return {source: path.stat().st_size if path.is_file() else 0}
    except (OSError, ValueError):
        return {source: 0}


def _line_number(data: bytes, offset: int) -> int:
    return data[:max(0, offset)].count(b"\n") + 1


def _marker_at(data: bytes, base: int, marker: str) -> dict:
    if not marker:
        return {"found": False, "line": 0, "offset": 0}
    index = data.find(marker.encode("latin-1", "replace"))
    if index < 0:
        return {"found": False, "line": 0, "offset": 0}
    return {"found": True, "line": _line_number(data, index),
            "offset": base + index}


def _slice_window(data: bytes, base: int, start: int,
                  end: int) -> tuple[str, int, int, bool]:
    if end <= start:
        return "", 1, 0, True
    rel_start = max(0, int(start) - base)
    rel_end = min(len(data), max(0, int(end) - base))
    line_start = data.rfind(b"\n", 0, rel_start) + 1
    aligned = rel_start == 0 or data[rel_start - 1:rel_start] == b"\n"
    chunk = data[line_start:rel_end]
    return (chunk.decode("latin-1", "replace"),
            _line_number(data, line_start), len(chunk), aligned)


def _collect_log_file(rootfs, source: str, pre_offsets: dict,
                      pre_check: dict | None, post_check: dict | None,
                      selfcheck_configured: bool) -> tuple[str, str, dict]:
    meta = {
        "path": source, "exists": False, "size": 0,
        "read_bytes": 0, "read_error": None, "truncated": False,
        "read_full": False, "lines": 0,
        "window": {
            "start": 0, "end": 0, "base": 0, "line": 1, "lines": 0,
            "bytes": 0, "complete": False, "start_aligned": True,
        },
        "selfcheck": {
            "configured": bool(selfcheck_configured), "ok": False,
            "pre": False, "post": False, "pre_line": 0, "post_line": 0,
            "reason": "",
        },
    }
    try:
        path = profile_prepare.resolve_path(rootfs, source)
    except (OSError, ValueError) as exc:
        meta["read_error"] = f"路径解析失败：{exc}"
        meta["selfcheck"]["reason"] = "日志源路径不合法"
        return "", "", meta
    try:
        exists = path.is_file()
    except OSError:
        exists = False
    if not exists:
        meta["selfcheck"]["reason"] = "日志源未生成"
        return "", "", meta
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            if size > READ_LIMIT:
                stream.seek(size - READ_LIMIT)
                data = stream.read()
                base = size - len(data)
                truncated = True
            else:
                data = stream.read()
                base = 0
                truncated = False
    except OSError as exc:
        meta["read_error"] = type(exc).__name__
        meta["selfcheck"]["reason"] = f"读取失败（{type(exc).__name__}）"
        return "", "", meta
    start = int(pre_offsets.get(source, size))
    end = size
    window_text, window_line, window_bytes, aligned = _slice_window(
        data, base, start, end)
    window_complete = bool(start >= base and end <= base + len(data)
                           and end >= start)
    full_text = data.decode("latin-1", "replace")
    meta.update(
        exists=True, size=size, read_bytes=len(data), truncated=truncated,
        read_full=bool(not truncated and len(data) >= size),
        lines=len(full_text.splitlines()),
    )
    meta["window"] = {
        "start": start, "end": end, "base": base, "line": window_line,
        "lines": len(window_text.splitlines()), "bytes": window_bytes,
        "complete": window_complete, "start_aligned": aligned,
    }
    checks = meta["selfcheck"]
    if selfcheck_configured:
        pre_marker = str((pre_check or {}).get("marker") or "")
        post_marker = str((post_check or {}).get("marker") or "")
        before = _marker_at(data, base, pre_marker)
        after = _marker_at(data, base, post_marker)
        checks.update({
            "pre": bool(before["found"]), "post": bool(after["found"]),
            "pre_line": before["line"], "post_line": after["line"],
        })
        if not checks["pre"]:
            checks["reason"] = "请求前的控制记录没有落到日志"
        elif not checks["post"]:
            checks["reason"] = "请求后的控制记录没有落到日志"
        else:
            checks["ok"] = True
    else:
        checks["reason"] = "档案没有声明采集通道自检"
    return full_text, window_text, meta


def _field_value(line: str, field: str) -> str | None:
    pattern = re.compile(
        r'(?<![\w])["\']?' + re.escape(field)
        + r'["\']?\s*[=:]\s*' + _VALUE, re.IGNORECASE)
    match = pattern.search(line)
    if not match:
        return None
    return match.group("value").strip().strip("\"'")


def _first_field(line: str, fields: list[str]):
    for field in fields:
        value = _field_value(line, field)
        if value is not None:
            return field, value
    return None, None


def _masked(value: str) -> bool:
    value = value.strip().strip("\"'")
    if not value:
        return False
    if len(value) >= 3 and set(value) <= set("*#xX.-"):
        return True
    low = value.lower()
    if low in ("redacted", "masked", "hidden", "removed", "filtered",
               "suppressed", "omitted", "not shown"):
        return True
    if re.fullmatch(r"[\[\(<{].*[\]\)>}]", value):
        return any(word in low[1:-1] for word in
                   ("redact", "mask", "hidden", "removed", "filtered"))
    return False


def _redact(text: str, probe: str) -> str:
    return redaction.line(text, probe)


def classify_log_window(lines, probe: str, fields: list[str],
                        *, collector_markers: list[str] | None = None,
                        channel_markers: list[str] | None = None,
                        channel_ok: bool = True,
                        window_complete: bool = True,
                        source: str = "", window_line: int = 1,
                        bytes_total: int = 0) -> dict:
    """Classify only the operation window, attributing via the run's probe."""
    collector_markers = [str(x) for x in (collector_markers or []) if x]
    channel_markers = [str(x) for x in (channel_markers or []) if x]
    raw = lines.splitlines() if isinstance(lines, str) else list(lines or [])
    app: list[tuple[int, str]] = []
    for offset, line in enumerate(raw):
        if not line.strip():
            continue
        if any(marker in line for marker in collector_markers):
            continue
        if any(marker in line for marker in channel_markers):
            continue
        app.append((window_line + offset, line))

    def base(kind: str, text: str) -> dict:
        return {
            "kind": kind, "line": 0, "excerpt": "", "text": text,
            "related_events": 0, "unattributed": 0,
            "unattributed_events": [], "events": [],
            "app_lines": len(app), "channel_ok": channel_ok,
            "window_complete": window_complete,
        }

    has_probe = bool(probe and not probe.startswith("{"))
    attributed = [(number, line) for number, line in app
                  if has_probe and probe in line]
    unattributed = [(number, line) for number, line in app
                    if not (has_probe and probe in line)]

    if not attributed:
        if not channel_ok:
            result = base(
                "channel_unverified",
                f"本次读取日志 {bytes_total} 字节，但采集通道有效性未核实；"
                "无法判断这次是真的没有记录，还是工具没有采到。")
            result["unattributed"] = len(unattributed)
            result["unattributed_events"] = [
                {"line": line_no, "excerpt": _redact(line[:1000], probe)}
                for line_no, line in unattributed[:20]]
            return result
        if not window_complete:
            result = base(
                "window_partial",
                "本次只读取到操作窗口的部分内容；无法确认窗口内有没有该操作的记录。")
            result["unattributed"] = len(unattributed)
            result["unattributed_events"] = [
                {"line": line_no, "excerpt": _redact(line[:1000], probe)}
                for line_no, line in unattributed[:20]]
            return result
        if not app:
            return base("no_event", f"本次在 {source} 未观察到该操作的记录")
        result = base(
            "unattributed",
            f"本次操作窗口内有 {len(app)} 行新增日志，"
            "但没有本次独立标记，无法确认属于这次操作")
        result["line"] = app[0][0]
        result["excerpt"] = _redact(app[0][1][:1000], probe)
        result["unattributed"] = len(unattributed)
        result["unattributed_events"] = [
            {"line": line_no, "excerpt": _redact(line[:1000], probe)}
            for line_no, line in unattributed[:20]]
        return result

    events = []
    for line_no, line in attributed:
        field, value = _first_field(line, fields)
        if field is None:
            kind = "field_missing"
            detail = "事件里没有出现被检查字段"
        elif value == "":
            kind = "field_missing"
            detail = "字段出现了，但没有值"
        elif value == probe:
            kind = "plaintext"
            detail = "字段值与该次独立标记完全一致"
        elif _masked(str(value)):
            kind = "masked"
            detail = "字段值按已知约定遮盖"
        else:
            kind = "unverified"
            detail = "字段值无法核对"
        events.append({
            "line": line_no, "field": field or "", "kind": kind,
            "detail": detail, "excerpt": _redact(line[:1000], probe),
            "value_state": kind,
        })

    counts = {
        kind: sum(1 for event in events if event["kind"] == kind)
        for kind in ("plaintext", "masked", "unverified", "field_missing")
    }
    kind = next(k for k in ("plaintext", "masked", "unverified", "field_missing")
                if counts[k])
    first = next(event for event in events if event["kind"] == kind)
    if kind == "plaintext":
        text = (f"有 {len(events)} 条可归到本次操作的事件，其中 "
                f"{counts['plaintext']} 条出现与本次独立标记完全一致的明文；"
                "只支持本次操作和该日志源")
    elif kind == "masked":
        text = (f"有 {len(events)} 条可归到本次操作的事件，其中 "
                f"{counts['masked']} 条字段按已知约定遮盖；"
                "这只描述这些事件")
    elif kind == "unverified":
        text = (f"有 {len(events)} 条可归到本次操作的事件，其中 "
                f"{counts['unverified']} 条字段值无法核对")
    else:
        text = (f"有 {len(events)} 条可归到本次操作的事件，"
                "但事件里没有出现被检查字段")
    if not channel_ok:
        text += "；采集通道自检未通过，可能还有未采到的记录"
    if not window_complete:
        text += "；操作窗口读取不完整，可能还有未读到的记录"
    result = base(kind, text)
    result.update(
        line=first["line"], excerpt=first["excerpt"],
        related_events=len(events), events=events,
        unattributed=len(unattributed),
        unattributed_events=[
            {"line": line_no, "excerpt": _redact(line[:1000], probe)}
            for line_no, line in unattributed[:20]])
    return result


def collect_logs(rootfs, collect_cfg: dict | None,
                 observation_def: dict | None, pre_offsets: dict,
                 pre_check: dict | None, post_check: dict | None,
                 *, probe: str = "") -> dict:
    collect_cfg = collect_cfg or {}
    log_cfg = (observation_def or {}).get("log") or {}
    source = _log_source(collect_cfg, observation_def)
    fields = [str(item) for item in (log_cfg.get("fields") or [])]
    collector_markers = [str(item) for item in
                         (log_cfg.get("collector_markers") or [])]
    selfcheck = collect_cfg.get("selfcheck") or {}
    configured = bool(selfcheck.get("binary"))
    full_text, window_text, meta = _collect_log_file(
        rootfs, source, pre_offsets, pre_check, post_check, configured)
    channel = meta.get("selfcheck") or {}
    channel_markers = [
        str((pre_check or {}).get("marker") or ""),
        str((post_check or {}).get("marker") or ""),
    ]
    channel_ok = bool(channel.get("configured") and channel.get("ok"))
    window_complete = bool((meta.get("window") or {}).get("complete"))
    core = classify_log_window(
        window_text, probe, fields,
        collector_markers=collector_markers,
        channel_markers=channel_markers,
        channel_ok=channel_ok, window_complete=window_complete,
        source=source, window_line=int((meta.get("window") or {}).get("line") or 1),
        bytes_total=int(meta.get("size") or 0))
    evidence_lines = [
        redaction.line(text, probe) for text in full_text.splitlines()
    ]
    return {
        "source": source, "meta": meta, "classification": core,
        "full_text": full_text, "window_text": window_text,
        "evidence_lines": evidence_lines,
        "channel_ok": channel_ok, "window_complete": window_complete,
        "fields": fields, "collector_markers": collector_markers,
    }


def _operation_basis(operation: dict | None, success_marker: str) -> str:
    if not operation or not operation.get("requested"):
        return "没有执行登录操作"
    if operation.get("status") is None:
        stage = operation.get("stage") or "未知"
        error = operation.get("error") or ""
        return f"登录请求未完成（{stage}{'：' + error if error else ''}）"
    status = operation.get("status")
    if operation.get("ok"):
        return f"登录成功（响应里出现 {success_marker}）"
    return (f"收到 HTTP {status}（{operation.get('bytes') or 0} 字节）；"
            f"响应里没有成功标记 {success_marker}，不能据此认定登录成功。"
            f"HTTP {status} 只证明请求被处理，不能证明认证逻辑执行到了写日志的代码。")


def _public_channel(meta: dict, pre_check: dict | None,
                    post_check: dict | None) -> dict:
    source = meta.get("selfcheck") or {}
    out = {
        "configured": bool(source.get("configured")),
        "ok": bool(source.get("ok")),
        "pre": bool(source.get("pre")),
        "post": bool(source.get("post")),
        "pre_line": source.get("pre_line") or 0,
        "post_line": source.get("post_line") or 0,
        "reason": source.get("reason") or "",
    }
    if pre_check is not None:
        out["pre_exit"] = pre_check.get("exit")
        out["pre_error"] = pre_check.get("error")
    if post_check is not None:
        out["post_exit"] = post_check.get("exit")
        out["post_error"] = post_check.get("error")
    return out


def _window_text(operation: dict | None) -> str:
    if not operation:
        return "本次运行内（时间未记录）"
    start = operation.get("started")
    end = operation.get("finished")
    if not isinstance(start, (int, float)):
        return "本次运行内（时间未记录）"
    def fmt(value):
        return time.strftime("%H:%M:%S", time.localtime(value))
    if isinstance(end, (int, float)) and end >= start:
        return f"{fmt(start)}–{fmt(end)}（来宾时钟，本次运行内）"
    return f"{fmt(start)} 起（本次运行内）"


def _incomplete_result(reason: str) -> dict:
    return {
        "kind": "incomplete", "line": 0, "excerpt": "", "text": f"观察未完成：{reason}",
        "related_events": 0, "unattributed": 0, "unattributed_events": [],
        "events": [], "app_lines": 0, "channel_ok": False,
        "window_complete": False,
    }


def build_observation(profile: dict, observation_def: dict | None,
                      operation: dict | None, log_result: dict,
                      *, collect_state: dict | None = None,
                      collectors: list[dict] | None = None,
                      pre_check: dict | None = None,
                      post_check: dict | None = None,
                      errors: list[str] | None = None) -> dict:
    """Assemble the user-facing observation record from raw run pieces."""
    obs = observation_def or fallback_observation(profile)
    op_cfg = obs.get("operation") or {}
    log_cfg = obs.get("log") or {}
    operation = operation or {}
    meta = (log_result or {}).get("meta") or {}
    source = str((log_result or {}).get("source") or log_cfg.get("source") or "")
    classification = (log_result or {}).get("classification") or {}
    channel = _public_channel(meta, pre_check, post_check)
    channel_ok = bool(channel.get("ok"))
    window_complete = bool((meta.get("window") or {}).get("complete"))
    marker = str(op_cfg.get("success_marker")
                 or operation.get("success_marker") or "index.asp")
    confirmed = bool(operation.get("requested")
                     and operation.get("stage") in ("post", "verify")
                     and operation.get("status") is not None)

    incomplete = ""
    if not operation.get("requested"):
        incomplete = "没有执行登录操作"
    elif not confirmed:
        stage = operation.get("stage") or "未记录"
        incomplete = f"登录请求未完成（{stage}）"
    elif not source:
        incomplete = "没有声明日志源"
    elif not meta.get("exists"):
        incomplete = f"日志源未就绪（{source} 未生成）"
    elif meta.get("read_error"):
        incomplete = f"日志读取失败（{meta.get('read_error')}）"

    if incomplete:
        result = _incomplete_result(incomplete)
    else:
        result = classification
    observation_ok = bool(
        not incomplete and confirmed and channel_ok and window_complete
        and result.get("kind") not in
        ("channel_unverified", "window_partial", "incomplete"))

    public_collectors = [_public_collector(item) for item in (collectors or [])]
    public_operation = {
        "kind": str(op_cfg.get("kind") or "login"),
        "path": str(op_cfg.get("path") or operation.get("path") or ""),
        "requested": bool(operation.get("requested")),
        "confirmed": confirmed,
        "authenticated": bool(operation.get("ok")),
        "status": operation.get("status"),
        "bytes": int(operation.get("bytes") or 0),
        "success_marker": marker,
        "success_marker_found": bool(operation.get("ok")),
        "basis": _operation_basis(operation, marker),
        "error": operation.get("error"),
    }
    public_log = {
        "source": source,
        "collected": bool(meta.get("exists")),
        "bytes": int(meta.get("size") or 0),
        "lines": int(meta.get("lines") or 0),
        "app_lines": int(result.get("app_lines") or 0),
        "read_bytes": int(meta.get("read_bytes") or 0),
        "read_full": bool(meta.get("read_full")),
        "truncated": bool(meta.get("truncated")),
        "window": meta.get("window") or {},
        "window_text": _window_text(operation),
        "channel": channel,
        "created": (collect_state or {}).get("created") or [],
        "collector": public_collectors[0] if public_collectors else {},
        "collectors": public_collectors,
        "evidence_lines": list((log_result or {}).get("evidence_lines") or []),
        "evidence_redacted": True,
    }
    return {
        "schema": 2,
        "id": obs.get("id") or "",
        "title": obs.get("title") or "登录请求与系统日志观察",
        "profile": profile.get("name") or obs.get("profile") or "",
        "binary": ((profile.get("firmware") or {}).get("binary") or ""),
        "program_sha256": ((profile.get("firmware") or {}).get("elf_sha256") or ""),
        "observation_ok": observation_ok,
        "operation": public_operation,
        "log": public_log,
        "result": result,
        "related_events": int(result.get("related_events") or 0),
        "events": result.get("events") or [],
        "coverage": obs.get("coverage") or "",
        "errors": list(errors or []),
    }


class LoginLogObserver:
    """Run one profile's login request and the surrounding syslog observation."""

    def __init__(self, rootfs, profile: dict, arch: str, observation_def: dict,
                 *, timeout: float = 8.0):
        self.root = Path(rootfs)
        self.profile = profile
        self.arch = arch
        self.observation_def = observation_def or fallback_observation(profile)
        self.timeout = float(timeout or 8.0)
        self.auth = dict(profile.get("auth") or {})
        operation = self.observation_def.get("operation") or {}
        if not self.auth.get("path"):
            self.auth["path"] = operation.get("path") or "/login.cgi"
        if not self.auth.get("success_marker"):
            self.auth["success_marker"] = operation.get("success_marker") or "index.asp"
        self.collect = profile.get("collect") or {}
        self.probe, self.channel_base = new_tokens()
        self.pre_check = None
        self.post_check = None
        self.pre_offsets: dict[str, int] = {}
        self.operation = None
        self.collect_state = {"created": [], "removed": [], "errors": []}
        self.collectors: list[dict] = []
        self.errors: list[str] = []
        self._prepared = False
        self._finished = False
        self._result = None

    def prepare(self) -> "LoginLogObserver":
        if self._prepared:
            return self
        self._prepared = True
        try:
            self.collect_state = profile_prepare.reset_collection(
                self.root, self.collect)
            for error in self.collect_state.get("errors") or []:
                self.errors.append(f"日志准备：{error}")
        except Exception as exc:                              # noqa: BLE001
            self.errors.append(f"日志准备失败：{type(exc).__name__}: {exc}")
        try:
            self.collectors = start_collectors(self.root, self.profile, self.arch)
            for item in self.collectors:
                if item.get("error"):
                    self.errors.append(
                        f"采集器 {item.get('binary')}：{item['error']}")
        except Exception as exc:                              # noqa: BLE001
            self.errors.append(f"采集器启动失败：{type(exc).__name__}: {exc}")
        try:
            self.pre_check = run_selfcheck(
                self.root, self.profile, self.arch, self.channel_base, "pre",
                timeout=self.timeout)
        except Exception as exc:                              # noqa: BLE001
            self.pre_check = _selfcheck_summary(
                ((self.collect.get("selfcheck") or {})), "pre")
            self.pre_check["error"] = f"{type(exc).__name__}: {exc}"[:200]
        return self

    def login(self, host: str, port: int) -> dict:
        self.pre_offsets = snapshot_log_sizes(
            self.root, self.collect, self.observation_def)
        try:
            self.operation = login_request(
                host, int(port), self.auth, self.probe, timeout=self.timeout)
        except Exception as exc:                              # noqa: BLE001
            self.operation = {
                "requested": True, "ok": False, "stage": "login",
                "started": time.time(), "finished": time.time(),
                "error": f"{type(exc).__name__}: {exc}"[:200],
                "status": None, "bytes": 0, "cookie": False,
                "graph_id": False, "path": self.auth.get("path") or "/login.cgi",
                "success_marker": self.auth.get("success_marker") or "index.asp",
            }
        return self.operation

    def after_checks(self) -> None:
        if self.post_check is not None or not self.pre_offsets:
            return
        try:
            self.post_check = run_selfcheck(
                self.root, self.profile, self.arch, self.channel_base, "post",
                timeout=self.timeout)
        except Exception as exc:                              # noqa: BLE001
            self.post_check = _selfcheck_summary(
                ((self.collect.get("selfcheck") or {})), "post")
            self.post_check["error"] = f"{type(exc).__name__}: {exc}"[:200]

    def finish(self) -> dict:
        if self._finished:
            return self._result
        if self.pre_offsets and self.post_check is None:
            self.after_checks()
        try:
            log_result = collect_logs(
                self.root, self.collect, self.observation_def, self.pre_offsets,
                self.pre_check, self.post_check, probe=self.probe)
        except Exception as exc:                              # noqa: BLE001
            self.errors.append(f"日志采集失败：{type(exc).__name__}: {exc}")
            log_result = {
                "source": "", "meta": {}, "classification": {},
                "channel_ok": False, "window_complete": False,
            }
        self._result = build_observation(
            self.profile, self.observation_def, self.operation, log_result,
            collect_state=self.collect_state, collectors=self.collectors,
            pre_check=self.pre_check, post_check=self.post_check,
            errors=self.errors)
        self._finished = True
        return self._result

    def stop(self) -> None:
        stop_collectors(self.collectors)

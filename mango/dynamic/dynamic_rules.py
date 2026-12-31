"""动态验证判定规则（移植自 fwmap 的 dyn.py / poc.py）。

这里只放纯函数，不启动进程、不发请求，方便单测。规则回答三个问题：

1. 崩溃归因：退出码 / 信号 / 模拟器日志 -> SIGSEGV / SIGABRT / SIGBUS；
2. 单条结果状态：crash / no-crash / auth-required / no-listener / not-run /
   env-broken / exec-confirmed；
3. 链级结论：把一轮载荷折叠成
   dynamic_confirmed / dynamic_crash / dynamic_unverified / dynamic_no_crash。

三条硬规则，和 fwmap 保持一致：

- **no-listener 不等于 no-crash。** 服务没起来是"未验证"，不是"没有漏洞"。
- **auth-required 不等于 no-crash。** 登录页重定向 / 401 / 403 可能来自
  认证层，也可能来自 handler 自身守卫；请求未证实到达目标 sink，不能算
  "这一发没打出崩溃"。
- **对照组崩了，全部结果降级为 env-broken。** 缺 NVRAM / 缺设备导致的必崩
  不是我们打出来的漏洞。
- **只有 crash 和 exec-confirmed 算正向证据。** no-crash 只表示"这一发没打出崩溃"。
"""
from __future__ import annotations

import re
import urllib.parse


CRASH_HINTS = ("uncaught target signal", "Segmentation fault", "Illegal instruction",
               "Bus error", "Aborted", "core dumped", "invalid memory access")

STATUSES = ("crash", "no-crash", "auth-required", "no-listener", "not-run",
            "env-broken", "exec-confirmed", "observation-confirmed",
            "service-identity-failed")

STATUS_LABELS = {
    "crash": "崩溃",
    "no-crash": "未崩溃",
    "auth-required": "未验证（需登录/拒绝访问）",
    "no-listener": "未验证（服务没起来）",
    "not-run": "未执行（只生成了 PoC）",
    "env-broken": "环境崩溃·未验证",
    "exec-confirmed": "命令已执行",
    "observation-confirmed": "受控状态观测确认",
    "service-identity-failed": "未验证（服务身份不匹配）",
}

# 链级结论：只有前两个是正向证据。
CHAIN_VERDICTS = ("dynamic_confirmed", "dynamic_crash", "dynamic_unverified", "dynamic_no_crash")

CHAIN_LABELS = {
    "dynamic_confirmed": "动态确认（命令执行）",
    "dynamic_crash": "动态崩溃",
    "dynamic_unverified": "动态未验证",
    "dynamic_no_crash": "未打出崩溃",
}


def is_crash_code(code) -> bool:
    """崩溃退出码：POSIX 被信号打死是负数，Windows 的 NTSTATUS >= 0x80000000。"""
    if code is None:
        return False
    if isinstance(code, bool) or not isinstance(code, int):
        return False
    return code < 0 or code >= 0x80000000


def crash_text(text: str) -> bool:
    low = str(text or "").lower()
    return any(hint.lower() in low for hint in CRASH_HINTS)


def auth_challenge(resp: str) -> dict | None:
    """识别 HTTP 认证门槛；只认 3xx 登录页重定向和 401/403。

    返回 None 表示响应不是可确认的认证门槛。普通 200 页面即使带登录表单
    也不在这里猜测——那可能是业务页面自己渲染了登录框。
    """
    text = str(resp or "")
    head = text.split("\r\n\r\n", 1)[0].replace("\r\n", "\n")
    if not head:
        return None
    lines = head.split("\n")
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})\b", lines[0].strip(), re.I)
    if not match:
        return None
    status = int(match.group(1))
    location = ""
    for line in lines[1:]:
        if line.lower().startswith("location:"):
            location = line.split(":", 1)[1].strip()
            break
    if status in (401, 403):
        return {"http_status": status, "location": location, "kind": "access-denied"}
    if 300 <= status < 400 and location:
        path = urllib.parse.unquote(location).lower()
        if any(hint in path for hint in ("login", "logon", "signin", "sign-in")):
            return {"http_status": status, "location": location,
                    "kind": "login-redirect"}
    return None


def signal_of(text: str, code) -> str:
    """从日志和退出码里认出"被什么打死的"。

    SIGSEGV 是访问越界，SIGABRT 多半是程序自己 abort，两者不能都写成"崩了"。
    """
    low = str(text or "").lower()
    if "caught sigsegv" in low or "segmentation fault" in low:
        return "SIGSEGV"
    if "sigabrt" in low or "aborted" in low:
        return "SIGABRT"
    if "sigbus" in low:
        return "SIGBUS"
    if isinstance(code, int) and not isinstance(code, bool) and code < 0:
        return {11: "SIGSEGV", 6: "SIGABRT", 7: "SIGBUS"}.get(-code, f"signal {-code}")
    return ""


def looks_like_error_page(resp: str) -> bool:
    """固件回错误页，通常说明参数名/字段不对——这一发没打到处理函数。"""
    low = str(resp or "").lower()
    return any(key in low for key in ("err_msg", "invalid", "no such", "not found"))


def result_status(*, crashed: bool, sent: bool, text: str = "", exit_code=None) -> str:
    """把一次请求的原始观察归一成状态。顺序不能反：先判崩溃，再判有没有发出去。"""
    if crashed or is_crash_code(exit_code) or crash_text(text):
        return "crash"
    if not sent:
        return "no-listener"
    return "no-crash"


def annotate_error_page(rows: list[dict]) -> None:
    """一行都没崩、但回的是错误页时，给这一批挂上 note，避免被当成"没漏洞"。"""
    rows = [row for row in rows if row.get("result", {}).get("status") == "no-crash"]
    if not rows:
        return
    resp = " ".join(str(row["result"].get("resp") or "") for row in rows)
    if not looks_like_error_page(resp):
        return
    for row in rows:
        row["result"]["note"] = ("固件回的是错误页（ERR_MSG）——很可能参数名/字段不全，"
                                 "这一发没打到处理函数，不能当成「没漏洞」")


def chain_verdict(rows: list[dict], *, env_broken: bool = False,
                  control_status: str = "") -> str:
    """把一条链的多发载荷折叠成一个结论。

    优先级：命令执行 > 崩溃 > 未验证 > 未崩溃。
    注意 env-broken 永远不会变成 dynamic_no_crash：环境坏了就没有"没崩"可言。
    """
    statuses = [str(row.get("result", {}).get("status") or "") for row in rows]
    if "exec-confirmed" in statuses:
        return "dynamic_confirmed"
    if "observation-confirmed" in statuses:
        return "dynamic_confirmed"
    if "crash" in statuses:
        return "dynamic_crash"
    if "service-identity-failed" in statuses:
        return "dynamic_unverified"
    if env_broken or control_status in {
            "crash", "no-listener", "service-identity-failed"}:
        return "dynamic_unverified"
    if statuses and all(status == "no-crash" for status in statuses):
        # 错误页的 no-crash 不等于"打到了、没崩"。
        if any(row.get("result", {}).get("note") for row in rows):
            return "dynamic_unverified"
        # A sent payload with no HTTP response at all (connection closed or
        # read timed out before any status line) does not show that the request
        # reached normal request handling. Keep the row observation as
        # no-crash, but do not upgrade an unacknowledged probe into a tested
        # "no-crash" chain verdict.
        unacknowledged = []
        for row in rows:
            result = row.get("result") or {}
            if ("http_status" in result
                    and result.get("http_status") in (None, 0)
                    and not result.get("resp")
                    and int(result.get("resp_len") or 0) == 0):
                unacknowledged.append(result)
        if unacknowledged:
            for result in unacknowledged:
                result["note"] = ("未收到 HTTP 响应，无法确认请求进入 handler；"
                                  "该链记为 dynamic_unverified")
            return "dynamic_unverified"
        return "dynamic_no_crash"
    return "dynamic_unverified"


def summarize(results: list[dict], control: dict | None, env_broken: bool) -> dict:
    counts = {status: 0 for status in STATUSES}
    verdicts = {name: 0 for name in CHAIN_VERDICTS}
    for item in results:
        for row in item.get("rows") or []:
            status = str(row.get("result", {}).get("status") or "?")
            counts[status] = counts.get(status, 0) + 1
        verdict = item.get("verdict") or "dynamic_unverified"
        verdicts[verdict] = verdicts.get(verdict, 0) + 1
    positive = verdicts["dynamic_confirmed"] + verdicts["dynamic_crash"]
    note = ("对照组崩溃，全部结果只算「未验证」" if env_broken else
            "no-listener 与 no-crash 分开统计；no-crash 不等于没有漏洞")
    if counts.get("auth-required"):
        note += ("；auth-required 是登录重定向/401/403，"
                 "未证实请求到达目标 sink")
    if counts.get("service-identity-failed"):
        note += ("；service-identity-failed 表示 listener 身份不匹配"
                 "或无法确认")
    return {
        "counts": counts,
        "verdicts": verdicts,
        "chains": len(results),
        "positive": positive,
        "control": (control or {}).get("status") if control else None,
        "env_broken": bool(env_broken),
        "note": note,
    }

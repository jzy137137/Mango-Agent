"""Agent-layer gate for model-proposed tool requests.

Scope: this module only decides whether a request the model proposed may run, and
returns a structured reason when it may not. It never reads or writes chain
extraction, rule gates, keep rules, fact grading or dynamic verification; those
stay untouched.

Three checks, all deterministic:

1. the tool must be in this run's allowlist (built-in tools, registered plugins,
   and mango only when the run enabled it; an explicit state['tool_allowlist']
   narrows it further);
2. an address argument must already have been observed in this run's successful
   evidence or belong to the task scope. The prompt already tells the model
   "addresses must come from tool output"; this enforces it;
3. the same (tool, args) pair must not have been executed already.

A decision whose requests are all refused raises GateRejected so the caller can
hand the reasons back to the model once before giving up on the round.
"""
from __future__ import annotations

import json
import re

from agent_layer import online_policy

ADDRESS_TOOLS = frozenset({"decompile", "decompiler_info", "def_use", "callers",
                           "callees", "xrefs", "function_at", "extract_chains",
                           "map_endpoints", "auth_profile", "flow_chains",
                           "backward_slices"})
HEX = re.compile(r"0[xX][0-9a-fA-F]+")
NAME_HEX = re.compile(r"\b(?:sub|fun)_([0-9a-fA-F]{3,})\b", re.I)


class GateRejected(ValueError):
    """Every request in one model decision was refused by the gate."""

    def __init__(self, rejections):
        self.rejections = list(rejections)
        super().__init__("gate rejected all tool requests: " + "; ".join(
            f"{item.get('tool')} -> {item.get('reason')}" for item in self.rejections))

    def feedback(self):
        return [dict(item, error="gate_rejected") for item in self.rejections]


def _normalize(value):
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return None


def observed_addresses(state):
    """Addresses the model may legitimately use: args and results of successful evidence."""
    found = set()
    for evidence in state.get("evidence") or []:
        if not evidence.get("ok"):
            continue
        for value in (evidence.get("args") or {}).values():
            if isinstance(value, str):
                found.update(_normalize(match) for match in HEX.findall(value))
        try:
            text = json.dumps(evidence.get("result"), ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            continue
        found.update(_normalize(match) for match in HEX.findall(text))
        # Evidence often names helpers as sub_2BA8C / FUN_00408850 without a
        # separate 0x address. Their hex suffix is still an observed address;
        # otherwise a loop that reads a complete result cannot decompile the
        # helper it just named.
        found.update(_normalize("0x" + match) for match in NAME_HEX.findall(text))
    found.discard(None)
    return found


def scope_addresses(state):
    """Addresses fixed by the task itself, independent of what the model asked for."""
    scope = set()
    for value in state.get("scope_addresses") or []:
        number = _normalize(value)
        if number is not None:
            scope.add(number)
    candidate = state.get("candidate") or {}
    if not isinstance(candidate, dict):
        candidate = {}
    values = [candidate.get("address"), (candidate.get("sink") or {}).get("ins_addr")]
    function = candidate.get("function") or {}
    if isinstance(function, dict):
        values.append(function.get("address"))
    for reference in candidate.get("references") or []:
        if isinstance(reference, dict):
            values.extend((reference.get("address"), reference.get("sink_address")))
    for value in values:
        number = _normalize(value)
        if number is not None:
            scope.add(number)
    return scope


def known_tools(state, ida, respect_allowlist=True):
    """Tools this run could call. ``respect_allowlist`` narrows to what the run allows;
    validation of a new allowlist must pass False, or a second narrower scope could
    never be applied (the old allowlist would reject the new names)."""
    import agent

    tools = set(agent.TOOLS) | set(getattr(agent, "LOCAL_TOOLS", {}))
    plugins = getattr(ida, "plugins", None)
    if plugins is not None:
        tools |= set(getattr(plugins, "tools", {}) or {})
    if state.get("allow_mango") or getattr(ida, "mango", None):
        tools.add("mango")
    if respect_allowlist:
        allowlist = state.get("tool_allowlist")
        if allowlist:
            tools &= set(allowlist)
    return tools


def check_request(state, request, ida, config):
    """Return None when the request may run, otherwise a structured rejection."""
    tool = request.get("tool")
    args = request.get("args")
    if not isinstance(tool, str) or tool not in known_tools(state, ida):
        return {"tool": tool, "args": args, "reason": "tool_not_allowed",
                "detail": "工具不在本次运行允许的清单内"}
    if not isinstance(args, dict):
        return {"tool": tool, "args": args, "reason": "invalid_arguments",
                "detail": "args 必须是对象"}
    if str(tool).startswith("plugin.toolsearch."):
        is_search = str(tool).endswith(".search")
        is_fetch = str(tool).endswith(".fetch")
        is_cards = str(tool).endswith(".cards")
        online = bool(args.get("online")) if is_search else (is_fetch or is_cards)
        if online:
            pol = online_policy.policy(state, config)
            if pol["offline_disabled"]:
                return {"tool": tool, "args": args, "reason": "online_not_allowed",
                        "detail": "offline_mode/offline_tools：本次运行禁止联网检索/抓取"}
            if not pol["allow_online"]:
                return {"tool": tool, "args": args, "reason": "online_not_allowed",
                        "detail": "本次运行未允许联网检索；如需联网请显式使用 --allow-online 开启"}
            used = pol["used"]
            if is_search:
                if used["online_searches"] >= pol["online_max_searches"]:
                    return {"tool": tool, "args": args, "reason": "online_budget_exhausted",
                            "detail": f"online search 次数已达上限 {pol['online_max_searches']}；请用离线索引/现有结果"}
                max_queries = args.get("max_queries", 1)
                if type(max_queries) is not int or max_queries < 1:
                    return {"tool": tool, "args": args, "reason": "invalid_arguments",
                            "detail": "max_queries 必须是正整数"}
                if max_queries > pol["online_max_queries"]:
                    return {"tool": tool, "args": args, "reason": "online_query_cap",
                            "detail": f"max_queries 超过本次上限 {pol['online_max_queries']}"}
                if "limit" in args:
                    limit = args.get("limit")
                    if type(limit) is not int or limit < 1:
                        return {"tool": tool, "args": args, "reason": "invalid_arguments",
                                "detail": "limit 必须是正整数"}
                    if limit > pol["online_max_results"]:
                        return {"tool": tool, "args": args, "reason": "online_result_cap",
                                "detail": f"limit 超过本次上限 {pol['online_max_results']}"}
            elif is_fetch:
                if used["online_fetches"] >= pol["online_max_fetches"]:
                    return {"tool": tool, "args": args, "reason": "online_budget_exhausted",
                            "detail": f"online fetch 次数已达上限 {pol['online_max_fetches']}"}
            elif is_cards:
                try:
                    limit = int(args.get("limit", 2))
                except (TypeError, ValueError):
                    limit = 2
                remaining = pol["online_max_fetches"] - used["online_fetches"]
                if remaining <= 0:
                    return {"tool": tool, "args": args, "reason": "online_budget_exhausted",
                            "detail": f"online fetch 次数已达上限 {pol['online_max_fetches']}"}
                if limit > remaining:
                    return {"tool": tool, "args": args, "reason": "online_budget_exhausted",
                            "detail": f"cards limit={limit} 超过剩余 fetch 预算 {remaining}"}
    if config.get("agent_gate_scope", "observed") != "off" and tool in ADDRESS_TOOLS:
        address = _normalize(args.get("address"))
        if address is None:
            return {"tool": tool, "args": args, "reason": "invalid_address",
                    "detail": "address 必须是十六进制字符串"}
        if address not in (observed_addresses(state) | scope_addresses(state)):
            return {"tool": tool, "args": args, "reason": "address_not_observed",
                    "detail": "地址必须来自本轮工具输出或任务范围；"
                              "先用 function_by_name / function_at / xrefs 取得它"}
    signature = json.dumps([tool, args], sort_keys=True, default=str)
    if signature in (state.get("seen") or []):
        return {"tool": tool, "args": args, "reason": "duplicate_request",
                "detail": "同样的请求已经执行过，换一个证据缺口"}
    return None


def enforce(state, requests, ida, config):
    """Gate a whole decision.

    Returns [(index, rejection), ...] for the requests that must be skipped.
    Raises GateRejected when every request was refused.
    """
    if not config.get("agent_gate", True):
        return []
    rejections = []
    for index, request in enumerate(requests):
        if not isinstance(request, dict):
            rejections.append((index, {"tool": None, "args": None,
                                       "reason": "invalid_request",
                                       "detail": "每个工具请求必须是对象"}))
            continue
        rejection = check_request(state, request, ida, config)
        if rejection:
            rejections.append((index, rejection))
    if len(rejections) == len(requests):
        raise GateRejected([item for _, item in rejections])
    return rejections


def _split(values):
    if isinstance(values, str):
        values = [item.strip() for item in values.split(",") if item.strip()]
    if not isinstance(values, (list, tuple)):
        raise ValueError("范围必须是字符串或列表")
    return [str(item).strip() for item in values if str(item).strip()]


def normalize_allowlist(values, state=None, ida=None):
    """Validate a tool allowlist. Unknown names are refused, not silently dropped."""
    import agent

    names = _split(values)
    if not names:
        raise ValueError("工具范围必须是非空的工具名列表")
    known = (known_tools(state or {}, ida, respect_allowlist=False)
             if ida is not None
             else (set(agent.TOOLS) | set(getattr(agent, "LOCAL_TOOLS", {})) | {"mango"}))
    unknown = [name for name in names if name not in known]
    if unknown:
        raise ValueError("未知工具：" + ", ".join(sorted(unknown)) +
                         "；可用：" + ", ".join(sorted(known)))
    return list(dict.fromkeys(names))


def normalize_addresses(values):
    """Validate task-scope addresses with the same rule the IDA layer uses."""
    import agent

    addresses = _split(values)
    if not addresses:
        raise ValueError("任务范围地址必须是非空列表")
    for address in addresses:
        agent.validate_address(address)
    return list(dict.fromkeys(addresses))


def apply_scope(state, allowlist=None, addresses=None, ida=None):
    """Write the run scope into state. None leaves that half untouched.

    Pass ``ida`` when plugins are already bound, so registered plugin tools are
    accepted by the allowlist check instead of being refused as unknown.
    """
    if allowlist is not None:
        state["tool_allowlist"] = normalize_allowlist(allowlist, state, ida)
    if addresses is not None:
        if isinstance(addresses, (list, tuple)) and not addresses:
            state["scope_addresses"] = []
        else:
            state["scope_addresses"] = normalize_addresses(addresses)
    return state

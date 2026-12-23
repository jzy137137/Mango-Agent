"""Rule-first unified router for the cloud (online) Agent entry point.

``cloud-agent`` turns a natural-language task plus optional structured inputs
(binary / rootfs / results / address seed) into one executable
``cloud-route/1`` object and can build the matching existing CLI command.
It never executes a tool and never calls a model by itself; the target workflow
keeps its own gate, allowlist and budget enforcement.

Design goals:
  * deterministic rules first; missing required inputs are reported rather than
    guessed;
  * the router fixes the tool allowlist, the caller cannot widen it later;
  * budgets follow the existing objective profiles and are clamped by config;
  * additive: old commands and ``agent-route/1`` are unchanged.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from agent_layer import task as agent_task

SCHEMA = 'cloud-route/1'
MAX_GOAL = 4000

WORKFLOW_ALIASES = {
    'auto': 'autonomous_static_analysis',
    'explore': 'autonomous_static_analysis',
    'autonomous_static_analysis': 'autonomous_static_analysis',
    'tool-discover': 'tool_discovery',
    'tool_discovery': 'tool_discovery',
    'review': 'candidate_review',
    'candidate_review': 'candidate_review',
    'batch': 'batch_candidate_review',
    'batch_candidate_review': 'batch_candidate_review',
}

# Tool allowlists are fixed here (first cut). Plugin tools are only made
# visible to tool_discovery; fetch is deliberately NOT exposed through the
# unified router (existing toolsearch/tool-discover remain the explicit paths).
TOOL_DISCOVERY_TOOLS = (
    'plugin.toolsearch.search',
    'plugin.firmware-auditor.scan',
    'plugin.fwsift.scan',
)

# Keep in sync with agent_layer.route (import lazily to avoid agent import at
# module import time). The values are copied at call time in _workflow_meta.
TOOL_WORDS = (
    '工具发现', '找工具', '查找工具', '工具推荐', '推荐工具', '选一个工具',
    '选择工具', '已接入工具', '工具候选', '能力卡', '工具检索', '工具搜索',
    'tool discovery', 'tool-discovery', 'toolsearch', 'tool search',
    'which tool', 'recommend tool', 'find a tool',
)
BATCH_WORDS = (
    '批量', '逐项', '每个候选', '每个', '全部', '所有', 'batch', '候选列表',
    '逐项检查', '逐个',
)

_WALK_WORDS = ('漏洞', '分析', '审计', '探索', '检查', '验证', '取证', '函数',
               '调用', 'explore', 'analyze', 'audit', 'reverse', 'vulnerab')
_HEX_ADDR = re.compile(r'\b0[xX][0-9a-fA-F]{3,16}\b')


class RouteError(ValueError):
    """A cloud route cannot be built or validated."""


def _workflow_meta():
    """Return workflow metadata (entrypoint, tool allowlist)."""
    from agent_layer import route as agent_route
    return {
        'tool_discovery': {
            'entrypoint': 'tool-discover',
            'tool_allowlist': TOOL_DISCOVERY_TOOLS,
            'description': '工具发现：只用已接入插件做检索/只读扫描/推荐，不做 IDA 漏洞链取证',
        },
        'autonomous_static_analysis': {
            'entrypoint': 'explore',
            'tool_allowlist': tuple(agent_route.WORKFLOWS['autonomous_static_analysis']['tool_allowlist']),
            'description': '自主静态分析：不依赖 Mango 告警，在 IDA 上多轮取证',
        },
        'candidate_review': {
            'entrypoint': 'review',
            'tool_allowlist': tuple(agent_route.WORKFLOWS['candidate_review']['tool_allowlist']),
            'description': '审查已有 Mango 候选或指定地址的静态证据',
        },
        'batch_candidate_review': {
            'entrypoint': 'batch',
            'tool_allowlist': tuple(agent_route.WORKFLOWS['batch_candidate_review']['tool_allowlist']),
            'description': '批量检查危险符号引用对应的调用者',
        },
    }


def _objective_profiles():
    import agent
    return agent.OBJECTIVE_PROFILES


def _text(value, name):
    if value is None:
        return None
    if not isinstance(value, str):
        raise RouteError(f'{name} must be a string')
    return value


def _rootfs_from_task(task):
    """Extract an existing local rootfs path mentioned in a task string."""
    text = str(task or '')
    for match in re.finditer(r'[A-Za-z]:[\\/][^\s，。；;]+', text):
        raw = match.group(0).strip('"\'`').rstrip('.,;:)]}')
        if Path(raw).exists():
            return raw
    for match in re.finditer(r'(?<![\w:])/[^\s，。；;]+', text):
        raw = match.group(0).strip('"\'`').rstrip('.,;:)]}')
        if raw.startswith('//'):
            continue
        if Path(raw).exists():
            return raw
    return None


def _normalize_seeds(seeds, task):
    values = []
    if seeds:
        if isinstance(seeds, str):
            values = [item.strip() for item in seeds.split(',') if item.strip()]
        elif isinstance(seeds, (list, tuple)):
            values = [str(item).strip() for item in seeds if str(item).strip()]
        else:
            raise RouteError('seed must be a string or list')
    for match in _HEX_ADDR.finditer(str(task or '')):
        values.append(match.group(0))
    result = []
    for item in values:
        if not re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}', item):
            raise RouteError('seed must be a hexadecimal address')
        lowered = item.lower()
        if lowered not in result:
            result.append(lowered)
    return result


def _detect_focus(goal, explicit):
    if explicit is not None:
        if explicit not in agent_task.FOCUSES:
            raise RouteError('focus must be one of: ' + ', '.join(sorted(agent_task.FOCUSES)))
        return explicit
    from agent_layer import route as agent_route
    return agent_route.detect_focus(goal)


def _limits(config, objective, max_rounds=None, max_tool_calls=None):
    config = config or {}
    profiles = _objective_profiles()
    if objective not in profiles:
        raise RouteError('objective must be one of: ' + ', '.join(sorted(profiles)))
    profile = profiles[objective]
    caps = {
        'max_rounds': config.get('max_rounds', profile['max_rounds']),
        'max_tool_calls': config.get('max_tool_calls', profile['max_tool_calls']),
    }
    for key, value in caps.items():
        if type(value) is not int or value < 1:
            caps[key] = profile[key]
    selected, notes = {}, []
    for key, requested, default in (
            ('max_rounds', max_rounds, profile['max_rounds']),
            ('max_tool_calls', max_tool_calls, profile['max_tool_calls'])):
        if requested is None:
            value = default
        else:
            if type(requested) is not int or requested < 1:
                raise RouteError(f'{key} must be a positive integer')
            value = requested
        if value > caps[key]:
            value = caps[key]
            notes.append(f'{key} 超过配置上限 {caps[key]}，已收敛')
        selected[key] = value
    return selected, notes


def _scores(goal, binary, rootfs, results):
    lower = str(goal or '').lower()
    scores = {
        'tool_discovery': 0,
        'autonomous_static_analysis': 0,
        'candidate_review': 0,
        'batch_candidate_review': 0,
    }
    if results:
        scores['candidate_review'] += 4
    if binary:
        scores['autonomous_static_analysis'] += 2
        if any(word in lower for word in BATCH_WORDS):
            scores['batch_candidate_review'] += 5
    if rootfs:
        scores['tool_discovery'] += 2
    if any(word in lower for word in TOOL_WORDS):
        scores['tool_discovery'] += 3
    if tool_task(binary=binary, rootfs=rootfs, results=results, goal=goal):
        scores['tool_discovery'] += 1
    return scores


def tool_task(*, binary, rootfs, results, goal):
    """Whether this is a tool-discovery task by the first-cut rules.

    Binary/results tasks are analysis-first; a bare rootfs or explicit
    tool-discovery wording routes to tool_discovery.
    """
    if results or binary:
        return False
    lower = str(goal or '').lower()
    return bool(rootfs) or any(word in lower for word in TOOL_WORDS)


def _route(workflow, meta, goal, focus, binary, rootfs, seeds, results, candidate,
           scope, limits, objective, allow_online, source, confidence, reason,
           requires, candidates, adjustments):
    return {
        'schema': SCHEMA,
        'workflow': workflow,
        'entrypoint': meta['entrypoint'],
        'goal': str(goal or '')[:MAX_GOAL],
        'focus': focus,
        'binary': binary,
        'rootfs': rootfs,
        'seeds': list(seeds),
        'results': results,
        'candidate': candidate,
        'scope_addresses': list(scope),
        'tool_allowlist': list(meta['tool_allowlist']),
        'limits': dict(limits),
        'objective': objective,
        'allow_online': bool(allow_online),
        'confidence': confidence,
        'source': source,
        'reason': reason,
        'requires_user_input': list(dict.fromkeys(requires)),
        'candidates': candidates,
        'adjustments': list(adjustments),
    }


def _missing(workflow, values):
    if workflow == 'tool_discovery':
        return ''
    if workflow == 'candidate_review':
        return '' if values.get('results') else 'candidate_review 需要 --results'
    if values.get('binary'):
        return ''
    return f'{workflow} 需要 --binary'


def plan(goal, *, binary=None, rootfs=None, seeds=None, results=None, candidate=0,
         workflow=None, focus=None, objective='fast', max_rounds=None,
         max_tool_calls=None, scope_addresses=None, allow_online=False,
         config=None):
    """Build and validate one ``cloud-route/1``.

    Missing required inputs produce a route with ``requires_user_input`` (the
    caller decides whether to print/ask); the route is not executable until the
    input is supplied.  ``workflow`` accepts both cloud-agent names and the
    existing agent-route workflow names.
    """
    if not isinstance(goal, str) or not goal.strip() or len(goal) > MAX_GOAL:
        raise RouteError('goal must be a non-empty string of at most 4000 characters')
    binary = _text(binary, 'binary')
    rootfs = _text(rootfs, 'rootfs')
    results = _text(results, 'results')
    if type(candidate) is not int or candidate < 0:
        raise RouteError('candidate must be a non-negative integer')
    if workflow is not None and workflow not in WORKFLOW_ALIASES:
        raise RouteError('unknown workflow: ' + str(workflow))
    if candidate and not results:
        raise RouteError('--candidate requires --results')

    meta_map = _workflow_meta()
    profiles = _objective_profiles()
    if objective not in profiles:
        raise RouteError('objective must be one of: ' + ', '.join(sorted(profiles)))
    limits, adjustments = _limits(config, objective, max_rounds, max_tool_calls)

    if rootfs is None:
        rootfs = _rootfs_from_task(goal)
    if rootfs and rootfs not in goal:
        goal = (goal.rstrip() + ' rootfs: ' + rootfs).strip()

    all_seeds = _normalize_seeds(seeds, goal)
    scope = []
    if scope_addresses:
        raw = scope_addresses.split(',') if isinstance(scope_addresses, str) else list(scope_addresses)
        for item in raw:
            item = str(item).strip()
            if not item:
                continue
            if not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]{1,16}', item):
                raise RouteError('scope must be hexadecimal addresses')
            if item not in scope:
                scope.append(item)

    scores = _scores(goal, binary, rootfs, results)
    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    candidates = [{'workflow': name, 'score': score} for name, score in ranked]

    requires = []
    selected = None
    source = 'rule'
    confidence = 'medium'
    reason = ''

    if workflow is not None:
        selected = WORKFLOW_ALIASES[workflow]
        source = 'explicit'
        confidence = 'high'
        reason = '用户显式指定 workflow'
    elif results:
        selected = 'candidate_review'
        confidence = 'high'
        reason = '提供了 --results，按已有候选复核处理'
    elif binary and any(word in str(goal).lower() for word in BATCH_WORDS):
        selected = 'batch_candidate_review'
        confidence = 'high'
        reason = '提供了 --binary 且任务含批量关键词'
    elif binary:
        selected = 'autonomous_static_analysis'
        confidence = 'high' if any(word in str(goal).lower() for word in _WALK_WORDS) else 'medium'
        reason = '提供了 --binary，按自主静态分析（explore）处理'
    elif tool_task(binary=binary, rootfs=rootfs, results=results, goal=goal):
        selected = 'tool_discovery'
        confidence = 'high' if rootfs or any(word in str(goal).lower() for word in TOOL_WORDS) else 'medium'
        reason = '工具发现关键词或 rootfs 输入，按 tool-discovery 处理'
    else:
        confidence = 'low'
        reason = f'规则无法确定工作流（候选 {candidates}）'
        requires.append('无法确定工作流，请提供 --binary / --rootfs / --results 或 --workflow')

    if selected:
        missing = _missing(selected, {'binary': binary, 'results': results})
        if missing:
            requires.append(missing)
            confidence = 'low'

    if selected == 'tool_discovery' and focus is None:
        focus = 'general'
    elif selected == 'candidate_review' and focus is None:
        focus = 'general'
    if selected is not None:
        focus = _detect_focus(goal, focus)
    online_workflows = ('tool_discovery', 'autonomous_static_analysis')
    if allow_online and selected not in online_workflows:
        adjustments.append('allow_online 只在 tool_discovery / autonomous_static_analysis 生效；该 workflow 未开启')
    if selected != 'autonomous_static_analysis' and all_seeds:
        all_seeds = []
    meta = meta_map.get(selected) if selected else None
    if meta is None:
        # Keep a valid, non-executable route so --dry-run can show the clarification.
        meta = {'entrypoint': None, 'tool_allowlist': ()}
    elif selected == 'autonomous_static_analysis' and allow_online:
        meta = dict(meta)
        meta['tool_allowlist'] = tuple(meta['tool_allowlist']) + ('plugin.toolsearch.search',)
    route = _route(selected, meta, goal, focus if focus is not None else _detect_focus(goal, None),
                   binary, rootfs, all_seeds, results, candidate, scope, limits,
                   objective, bool(allow_online) if selected in online_workflows else False,
                   source, confidence, reason, requires, candidates, adjustments)
    validate(route, require_executable=False)
    return route


def validate(route, *, require_executable=False, config=None):
    """Raise ``RouteError`` for malformed routes or widened allowlists."""
    if not isinstance(route, dict):
        raise RouteError('route must be an object')
    if route.get('schema') != SCHEMA:
        raise RouteError('route schema must be ' + SCHEMA)
    requires = route.get('requires_user_input') or []
    if not isinstance(requires, list):
        raise RouteError('requires_user_input must be a list')
    workflow = route.get('workflow')
    if workflow is None:
        if require_executable:
            raise RouteError('route has no workflow')
        return True
    if workflow not in _workflow_meta():
        raise RouteError('unknown workflow: ' + str(workflow))
    meta = _workflow_meta()[workflow]
    if route.get('entrypoint') != meta['entrypoint']:
        raise RouteError('entrypoint mismatch for workflow')
    if route.get('focus') not in agent_task.FOCUSES:
        raise RouteError('invalid focus')
    tools = route.get('tool_allowlist')
    if not isinstance(tools, list) or not tools:
        raise RouteError('tool_allowlist must be a nonempty list')
    allowed = set(meta['tool_allowlist'])
    if workflow == 'autonomous_static_analysis' and route.get('allow_online'):
        allowed.add('plugin.toolsearch.search')
    if not set(tools) <= allowed:
        raise RouteError('tool_allowlist exceeds workflow allowlist')
    limits = route.get('limits')
    if not isinstance(limits, dict):
        raise RouteError('limits must be an object')
    for key in ('max_rounds', 'max_tool_calls'):
        value = limits.get(key)
        if type(value) is not int or value < 1:
            raise RouteError(f'{key} must be a positive integer')
    if config:
        for key in ('max_rounds', 'max_tool_calls'):
            cap = config.get(key)
            if type(cap) is int and limits[key] > cap:
                raise RouteError(f'{key} exceeds configured cap')
    if route.get('objective') not in _objective_profiles():
        raise RouteError('invalid objective')
    if require_executable:
        if requires:
            raise RouteError('route still requires user input: ' + '; '.join(str(x) for x in requires))
        missing = _missing(workflow, route)
        if missing:
            raise RouteError(missing)
    return True


def is_executable(route):
    return bool(isinstance(route, dict) and route.get('workflow') in _workflow_meta()
                and not route.get('requires_user_input'))


def load(path):
    value = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    validate(value, require_executable=True)
    return value


def _join_tools(tools):
    return ','.join(tools)


def build_command(route, *, python=None, agent_path=None, config_path=None,
                  offline=False, ida_pack=None, run_dir=None, mode='api'):
    """Build the existing-CLI argv for an executable cloud route."""
    validate(route, require_executable=True)
    if mode not in ('api', 'handoff'):
        raise RouteError('mode must be api or handoff')
    python = python or sys.executable
    agent_path = str(agent_path or (Path(__file__).resolve().parent.parent / 'agent.py'))
    argv = [python, '-X', 'utf8', agent_path]
    if config_path:
        argv += ['--config', str(config_path)]
    if offline:
        argv.append('--offline')
    if ida_pack:
        argv += ['--ida-pack', str(ida_pack)]
    workflow = route['workflow']
    objective = route['objective']
    limits = route['limits']
    if workflow == 'tool_discovery':
        argv += ['tool-discover', route['goal'],
                 '--objective', objective,
                 '--max-rounds', str(limits['max_rounds']),
                 '--max-tools', str(limits['max_tool_calls']),
                 '--tools', _join_tools(route['tool_allowlist'])]
        if route.get('allow_online'):
            argv.append('--allow-online')
        if run_dir:
            argv += ['--run-dir', str(run_dir)]
    elif workflow == 'autonomous_static_analysis':
        argv += ['explore', route['binary'],
                 '--focus', route['focus'],
                 '--mode', mode,
                 '--objective', objective,
                 '--max-rounds', str(limits['max_rounds']),
                 '--max-tools', str(limits['max_tool_calls']),
                 '--tools', _join_tools(route['tool_allowlist']),
                 '--task', route['goal']]
        if route.get('allow_online'):
            argv.append('--allow-online')
        for seed in route.get('seeds') or []:
            argv += ['--seed', seed]
    elif workflow == 'candidate_review':
        argv += ['review', '--results', route['results'],
                 '--mode', mode, '--objective', objective,
                 '--tools', _join_tools(route['tool_allowlist'])]
        if route.get('candidate'):
            argv += ['--candidate', str(route['candidate'])]
        if route.get('binary'):
            argv += ['--binary', route['binary']]
        if route.get('scope_addresses'):
            argv += ['--scope', ','.join(route['scope_addresses'])]
    elif workflow == 'batch_candidate_review':
        argv += ['batch', route['binary'],
                 '--focus', route['focus'],
                 '--task', route['goal'],
                 '--objective', objective]
        if run_dir:
            argv += ['--run-dir', str(run_dir)]
    else:  # pragma: no cover - validate already rejects
        raise RouteError('unsupported workflow: ' + str(workflow))
    return argv

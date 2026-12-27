"""Rule-first router for the single-agent entry points.

The router never executes a tool. It maps a task to one of the registered
workflows, fixes the tool allowlist and the hard budget, and returns a
validated ``agent-route/1`` object. A model draft is optional and is consulted
only when the deterministic rules are ambiguous; the program still validates the
draft against the same workflow catalogue and never lets it add tools or raise
the budget.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from agent_layer import task as agent_task

SCHEMA = 'agent-route/1'
MAX_GOAL = 4000

CORE_TOOLS = ('decompile', 'decompiler_info', 'def_use', 'callers', 'callees',
              'xrefs', 'function_by_name', 'function_at', 'strings',
              'extract_chains', 'classify_source', 'entry_role',
              'map_endpoints', 'auth_profile', 'flow_chains', 'backward_slices')
DISCOVERY_TOOLS = ('functions', 'string_page')
# candidate_queue belongs to discovery, not candidate review/batch child runs.
AUTONOMOUS_EXTRA = ('candidate_queue', 'config_write_path', 'static_rules',
                    'action_param_chains', 'upload_flow', 'auth_logic')
_HEX = re.compile(r'^(?:0[xX])?[0-9a-fA-F]{1,16}$')

WORKFLOWS = {
    'candidate_review': {
        'entrypoint': 'review',
        'description': '审查已有 Mango 候选或指定地址的静态证据',
        'requires_any': ('results', 'address'),
        'tool_allowlist': CORE_TOOLS,
        'default_focus': 'general',
    },
    'autonomous_static_analysis': {
        'entrypoint': 'explore',
        'description': '不依赖已有告警，自主发现某类静态风险线索',
        'requires_any': ('binary',),
        'tool_allowlist': CORE_TOOLS + DISCOVERY_TOOLS + AUTONOMOUS_EXTRA,
        'default_focus': 'cmdi',
    },
    'batch_candidate_review': {
        'entrypoint': 'batch',
        'description': '批量检查危险符号引用对应的调用者',
        'requires_any': ('binary',),
        'tool_allowlist': CORE_TOOLS,
        'default_focus': 'cmdi',
    },
}

# capability / risk for built-in tools. mango and plugin tools are deliberately
# outside every workflow: they execute local code, so a route must not opt them
# in implicitly.
TOOL_CAPABILITIES = {
    'decompile': ('decompile', 'read_only'),
    'decompiler_info': ('decompile', 'read_only'),
    'def_use': ('dataflow', 'read_only'),
    'callers': ('callgraph', 'read_only'),
    'callees': ('callgraph', 'read_only'),
    'xrefs': ('xref', 'read_only'),
    'function_by_name': ('symbol', 'read_only'),
    'function_at': ('symbol', 'read_only'),
    'strings': ('strings', 'read_only'),
    'extract_chains': ('chain_analysis', 'read_only'),
    'classify_source': ('source_classification', 'read_only'),
    'entry_role': ('reachability', 'read_only'),
    'map_endpoints': ('endpoint', 'read_only'),
    'auth_profile': ('auth', 'read_only'),
    'flow_chains': ('flow_analysis', 'read_only'),
    'backward_slices': ('backward_slice', 'read_only'),
    'config_write_path': ('chain', 'read_only'),
    'static_rules': ('chain', 'read_only'),
    'action_param_chains': ('chain', 'read_only'),
    'upload_flow': ('chain', 'read_only'),
    'auth_logic': ('chain', 'read_only'),
    'candidate_queue': ('discover', 'read_only'),
    'functions': ('discover', 'read_only'),
    'string_page': ('discover', 'read_only'),
    'mango': ('external_static_analysis', 'local_execute'),
}

_CMDI_WORDS = ('命令注入', '命令执行', 'cmdi', 'system', 'popen', 'dosystemcmd', 'rce')
_OVERFLOW_WORDS = ('溢出', 'overflow', '缓冲区', 'strcpy', 'memcpy', 'bof', '越界')
_BATCH_WORDS = ('批量', '逐项', '每个', '全部', '所有', 'batch', '候选列表')
_REVIEW_WORDS = ('审查', '复核', 'review', '候选', 'candidate', '指定函数')
_EXPLORE_WORDS = ('自主', '探索', '寻找', '找', '发现', '扫描', '有哪些',
                  'explore', 'search', '检查', '分析')


class RouteError(ValueError):
    """A route cannot be built or validated."""


def _text(value, name):
    if value is None:
        return None
    if not isinstance(value, str):
        raise RouteError(f'{name} must be a string')
    return value


def _address(value):
    if value is None:
        return None
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise RouteError('address must be a hexadecimal string')
    return value


def _scope_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        values = [item.strip() for item in value.split(',') if item.strip()]
    elif isinstance(value, (list, tuple)):
        values = [str(item).strip() for item in value if str(item).strip()]
    else:
        raise RouteError('scope must be a string or list')
    result = []
    for item in values:
        item = _address(item)
        if item and item not in result:
            result.append(item)
    return result


def detect_focus(text, explicit=None):
    if explicit is not None:
        if explicit not in agent_task.FOCUSES:
            raise RouteError('focus must be one of: ' + ', '.join(sorted(agent_task.FOCUSES)))
        return explicit
    lower = str(text or '').lower()
    if any(word in lower for word in _CMDI_WORDS):
        return 'cmdi'
    if any(word in lower for word in _OVERFLOW_WORDS):
        return 'overflow'
    return 'general'


def _scores(text, results, address, binary):
    lower = str(text or '').lower()
    scores = {name: 0 for name in WORKFLOWS}
    if results:
        scores['candidate_review'] += 4
    if address:
        scores['candidate_review'] += 3
    for word in _REVIEW_WORDS:
        if word in lower:
            scores['candidate_review'] += 1
    for word in _BATCH_WORDS:
        if word in lower:
            scores['batch_candidate_review'] += 3
    for word in _EXPLORE_WORDS:
        if word in lower:
            scores['autonomous_static_analysis'] += 1
    if binary and not results and not address:
        scores['autonomous_static_analysis'] += 1
    return scores


def _required_missing(workflow, values):
    required = WORKFLOWS[workflow]['requires_any']
    if any(values.get(key) for key in required):
        return ''
    return f'{workflow} 需要 ' + ' 或 '.join('--' + key for key in required)


def _limits(config, max_rounds=None, max_tool_calls=None):
    """Return the selected budget and any clamping notes."""
    config = config or {}

    def cap(key, fallback):
        value = config.get(key, fallback)
        return value if type(value) is int and value >= 1 else fallback

    caps = {'max_rounds': cap('max_rounds', 6),
            'max_tool_calls': cap('max_tool_calls', 16)}
    selected, notes = {}, []
    for key, requested in (('max_rounds', max_rounds), ('max_tool_calls', max_tool_calls)):
        if requested is None:
            selected[key] = caps[key]
            continue
        if type(requested) is not int or requested < 1:
            raise RouteError(key + ' must be a positive integer')
        if requested > caps[key]:
            selected[key] = caps[key]
            notes.append(f'{key} 超过配置上限 {caps[key]}，已收敛')
        else:
            selected[key] = requested
    return selected, notes


def capabilities(registry=None):
    """Describe built-in, mango and (optional) plugin tools for the router."""
    import agent

    result = {}
    for name in dict.fromkeys(list(agent.TOOLS) + list(getattr(agent, 'LOCAL_TOOLS', {}))):
        capability, risk = TOOL_CAPABILITIES.get(name, ('unknown', 'read_only'))
        result[name] = {
            'capability': capability,
            'risk': risk,
            'allowed_workflows': [
                workflow for workflow, meta in WORKFLOWS.items()
                if name in meta['tool_allowlist']],
        }
    result['mango'] = {'capability': 'external_static_analysis',
                       'risk': 'local_execute', 'allowed_workflows': []}
    if registry is not None:
        for name in getattr(registry, 'tools', {}) or {}:
            result[name] = {'capability': 'plugin', 'risk': 'local_execute',
                            'allowed_workflows': []}
    return result


def _route(workflow, goal, focus, binary, address, results, scope, limits,
           source, confidence, reason, requires, candidates, adjustments):
    meta = WORKFLOWS.get(workflow)
    return {
        'schema': SCHEMA,
        'workflow': workflow,
        'goal': str(goal or '')[:MAX_GOAL],
        'focus': focus,
        'binary': binary,
        'address': address,
        'results': results,
        'scope_addresses': list(scope),
        'tool_allowlist': list(meta['tool_allowlist']) if meta else [],
        'limits': dict(limits),
        'confidence': confidence,
        'source': source,
        'reason': reason,
        'requires_user_input': list(dict.fromkeys(requires)),
        'candidates': candidates,
        'adjustments': list(adjustments),
    }


def plan(goal, *, binary=None, address=None, results=None, workflow=None, focus=None,
         scope_addresses=None, max_rounds=None, max_tool_calls=None, config=None,
         draft=None):
    """Build and validate one route.

    ``draft`` is an optional ``callable(prompt) -> dict|str``. It is consulted
    only when the rule result is ambiguous or missing a required input; its
    answer may choose the workflow but cannot change the tool allowlist or the
    budget caps.
    """
    if not isinstance(goal, str) or len(goal) > MAX_GOAL:
        raise RouteError('goal must be a string of at most 4000 characters')
    binary = _text(binary, 'binary')
    results = _text(results, 'results')
    address = _address(address)
    scope = _scope_list(scope_addresses)
    focus = detect_focus(goal, focus)
    limits, adjustments = _limits(config, max_rounds, max_tool_calls)
    values = {'binary': binary, 'address': address, 'results': results}

    scores = _scores(goal, results, address, binary)
    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    candidates = [{'workflow': name, 'score': score} for name, score in ranked]
    requires = []
    selected = None
    source = 'rule'
    confidence = 'medium'
    reason = ''

    if workflow is not None:
        if workflow not in WORKFLOWS:
            raise RouteError('unknown workflow: ' + str(workflow))
        selected = workflow
        source = 'explicit'
        confidence = 'high'
        reason = '用户显式指定 workflow'
    elif ranked[0][1] >= 2 and (len(ranked) == 1 or ranked[0][1] > ranked[1][1]):
        selected = ranked[0][0]
        confidence = 'high' if ranked[0][1] >= 4 else 'medium'
        reason = f'规则匹配 {selected}（得分 {ranked[0][1]}，候选 {candidates}）'
    else:
        confidence = 'low'
        reason = f'规则无法唯一确定工作流（候选 {candidates}）'
        requires.append('无法确定工作流，请选择：' + ' / '.join(WORKFLOWS))

    if selected:
        missing = _required_missing(selected, values)
        if missing:
            requires.append(missing)
            confidence = 'low'

    if draft is not None and (selected is None or requires):
        try:
            proposed = draft(route_prompt(goal, binary=binary, address=address,
                                          results=results, config=config))
            if isinstance(proposed, str):
                proposed = json.loads(proposed)
            if not isinstance(proposed, dict):
                raise RouteError('model draft must be a JSON object')
            proposed_workflow = proposed.get('workflow')
            if proposed_workflow not in WORKFLOWS:
                raise RouteError('model draft proposed an unknown workflow')
            missing = _required_missing(proposed_workflow, values)
            if missing:
                raise RouteError('model draft is missing ' + missing)
            selected = proposed_workflow
            source = 'model_draft'
            confidence = 'medium'
            if proposed.get('focus') in agent_task.FOCUSES:
                focus = proposed['focus']
            reason = '模型草案：' + str(proposed.get('reason', ''))[:300]
            requires = [item for item in requires if item.startswith('模型草案')]
        except (RouteError, ValueError, TypeError, json.JSONDecodeError) as exc:
            requires.append('模型草案未通过校验：' + str(exc)[:200])

    route = _route(selected, goal, focus, binary, address, results, scope, limits,
                   source, confidence, reason, requires, candidates, adjustments)
    validate(route, config=config, executable=not route['requires_user_input'])
    return route


def route_prompt(goal, *, binary=None, address=None, results=None, config=None):
    """Prompt for an optional model draft; only workflow/focus/reason are read."""
    limits, _ = _limits(config)
    lines = [
        'You are a rule-first analysis router. Return ONE JSON object, no markdown.',
        'Pick exactly one workflow from the catalogue. Do not invent tools, targets or budgets.',
        'The program validates your answer; an unknown or unsupported workflow will be refused.',
        '',
        'Workflows:',
    ]
    for name, meta in WORKFLOWS.items():
        lines.append(f'- {name}: {meta["description"]}; entrypoint={meta["entrypoint"]}')
    lines += [
        '',
        f'Task: {str(goal or "")[:MAX_GOAL]}',
        f'Binary: {binary or "unknown"}',
        f'Address: {address or "unknown"}',
        f'Results: {results or "unknown"}',
        f'Budget caps: max_rounds={limits["max_rounds"]}, max_tool_calls={limits["max_tool_calls"]}',
        '',
        'Return:',
        '{"schema":"agent-route/1","workflow":"<name>","focus":"cmdi|overflow|general",'
        '"reason":"short Chinese explanation"}',
    ]
    return '\n'.join(lines)


def validate(route, config=None, executable=True):
    """Raise ``RouteError`` when a route is malformed or outside its workflow."""
    if not isinstance(route, dict):
        raise RouteError('route must be an object')
    if route.get('schema') != SCHEMA:
        raise RouteError('route schema must be ' + SCHEMA)
    workflow = route.get('workflow')
    requires = route.get('requires_user_input') or []
    if not isinstance(requires, list):
        raise RouteError('requires_user_input must be a list')
    if executable and requires:
        raise RouteError('route still requires user input')
    if workflow is None:
        if executable:
            raise RouteError('route has no workflow')
        return True
    if workflow not in WORKFLOWS:
        raise RouteError('unknown workflow: ' + str(workflow))
    if route.get('focus') not in agent_task.FOCUSES:
        raise RouteError('invalid focus')
    tools = route.get('tool_allowlist')
    if not isinstance(tools, list) or not tools:
        raise RouteError('tool_allowlist must be a nonempty list')
    allowed = set(WORKFLOWS[workflow]['tool_allowlist'])
    if not set(tools) <= allowed:
        raise RouteError('tool_allowlist exceeds workflow allowlist')
    import agent
    unknown = set(tools) - set(agent.TOOLS) - set(getattr(agent, 'LOCAL_TOOLS', {}))
    if unknown:
        raise RouteError('unknown tools: ' + ', '.join(sorted(unknown)))
    values = {'binary': route.get('binary'), 'address': route.get('address'),
              'results': route.get('results')}
    missing = _required_missing(workflow, values)
    if executable and missing:
        raise RouteError(missing)
    limits = route.get('limits')
    if not isinstance(limits, dict):
        raise RouteError('limits must be an object')
    for key in ('max_rounds', 'max_tool_calls'):
        value = limits.get(key)
        if type(value) is not int or value < 1:
            raise RouteError(f'{key} must be a positive integer')
        if config and type(config.get(key)) is int and value > config[key]:
            raise RouteError(f'{key} exceeds configured cap')
    agent_task.build(goal=route.get('goal', ''), focus=route['focus'], workflow=workflow,
                     binary=route.get('binary'), address=route.get('address'),
                     scope_addresses=route.get('scope_addresses') or [],
                     limits=limits)
    return True


def is_executable(route):
    return bool(isinstance(route, dict) and route.get('workflow') in WORKFLOWS
                and not route.get('requires_user_input'))


def load(path):
    """Read and validate one route file generated by the ``route`` command."""
    try:
        value = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    except (OSError, ValueError) as exc:
        raise RouteError('cannot read route: ' + str(exc)) from None
    validate(value, executable=True)
    return value


def to_task(route):
    """Convert an executable route to the shared ``agent-task/1`` object."""
    validate(route, executable=True)
    return agent_task.build(
        goal=route.get('goal', ''), focus=route['focus'], workflow=route['workflow'],
        binary=route.get('binary'), address=route.get('address'),
        scope_addresses=route.get('scope_addresses') or [], limits=route.get('limits'))


def entrypoint(route):
    """Return the CLI entrypoint registered for a validated executable route."""
    validate(route, executable=True)
    return WORKFLOWS[route['workflow']]['entrypoint']


def apply_to_state(state, route, note=None):
    """Write an executable route into a run state for a workflow to consume."""
    if not isinstance(state, dict):
        raise RouteError('state must be an object')
    if not is_executable(route):
        raise RouteError('route is not executable')
    task = to_task(route)
    state['task'] = task
    state['limits'] = dict(task['limits'])
    state['tool_allowlist'] = list(route['tool_allowlist'])
    state['scope_addresses'] = list(route['scope_addresses'])
    audit(state, route, note=note)
    return task


def audit(state, route, note=None):
    """Store the route on the run state and add a trajectory entry."""
    if not isinstance(state, dict):
        raise RouteError('state must be an object')
    state['route'] = route
    summary = f"{route.get('workflow') or 'clarify'} ({route.get('source')}, {route.get('confidence')})"
    action = 'selected' if route.get('workflow') else 'needs_input'
    if note is not None:
        note(state, 'router', action, summary, workflow=route.get('workflow'))
    else:
        state.setdefault('trajectory', []).append({
            'step': len(state['trajectory']) + 1, 'round': state.get('round', 0),
            'actor': 'router', 'action': action, 'summary': summary, 'time': time.time()})
    return route

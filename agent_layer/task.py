"""Versioned task object for the single-agent entry points.

The object is deliberately small and stdlib-only: it records what the user asked
for, which workflow should execute it, the task scope and the hard budget. It is
stored in ``state['task']`` so a resumed run and the final report agree on the
same task instead of reconstructing it from CLI flags.
"""
from __future__ import annotations

import re

SCHEMA = 'agent-task/1'
FOCUSES = frozenset({'cmdi', 'overflow', 'general'})
WORKFLOWS = frozenset({'candidate_review', 'autonomous_static_analysis',
                       'batch_candidate_review', 'tool_discovery'})
DEFAULT_CONSTRAINTS = ('只读分析', '所有结论引用证据')
MAX_GOAL = 4000
_ADDRESS = re.compile(r'^(?:0[xX])?[0-9a-fA-F]{1,16}$')


def _address(value):
    if value is None:
        return None
    if not isinstance(value, str) or not _ADDRESS.fullmatch(value):
        raise ValueError('address must be a hexadecimal string')
    return value


def _limits(limits):
    result = {}
    for key in ('max_rounds', 'max_tool_calls'):
        if limits is None or key not in limits:
            continue
        value = limits[key]
        if type(value) is not int or value < 1:
            raise ValueError(f'{key} must be a positive integer')
        result[key] = value
    return result


def build(goal='', focus='general', workflow='candidate_review', binary=None,
          address=None, scope_addresses=None, limits=None, constraints=None):
    """Build a validated ``agent-task/1`` object."""
    if not isinstance(goal, str) or len(goal) > MAX_GOAL:
        raise ValueError('goal must be a string of at most 4000 characters')
    if focus not in FOCUSES:
        raise ValueError('focus must be one of: ' + ', '.join(sorted(FOCUSES)))
    if workflow not in WORKFLOWS:
        raise ValueError('workflow must be one of: ' + ', '.join(sorted(WORKFLOWS)))
    if binary is not None and not isinstance(binary, str):
        raise ValueError('binary must be a string when present')
    scopes = []
    for value in scope_addresses or ():
        value = _address(value)
        if value and value not in scopes:
            scopes.append(value)
    if constraints is None:
        constraints = DEFAULT_CONSTRAINTS
    if not isinstance(constraints, (list, tuple)) or any(
            not isinstance(item, str) for item in constraints):
        raise ValueError('constraints must be a list of strings')
    return {
        'schema': SCHEMA,
        'goal': goal,
        'focus': focus,
        'workflow': workflow,
        'binary': binary,
        'address': _address(address),
        'scope_addresses': scopes,
        'constraints': list(constraints),
        'limits': _limits(limits),
    }


def validate(task):
    """Raise ``ValueError`` when ``task`` is not a valid ``agent-task/1`` object."""
    if not isinstance(task, dict):
        raise ValueError('task must be an object')
    build(goal=task.get('goal', ''), focus=task.get('focus'),
          workflow=task.get('workflow'), binary=task.get('binary'),
          address=task.get('address'), scope_addresses=task.get('scope_addresses'),
          limits=task.get('limits'), constraints=task.get('constraints'))
    if task.get('schema') != SCHEMA:
        raise ValueError('task schema must be ' + SCHEMA)
    return True


def workflow(task):
    """Return the workflow id of a task, or ``None`` for an absent/invalid task."""
    return task.get('workflow') if isinstance(task, dict) else None

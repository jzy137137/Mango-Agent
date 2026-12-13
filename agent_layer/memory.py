"""Cross-run memory for the agent layer. No model, no training, plain JSON.

A run forgets everything the moment it ends, so the next run on the same binary
re-discovers which tools actually return evidence and which requests the gate
refuses. This module records those facts per binary SHA-256 and can hand a short
hint to the next request packet.

It never reads or writes chains, rules, keep decisions or verdicts: the only
things stored are tool success/failure counts, gate rejection reasons, round and
tool-call usage, and the status the previous run ended with. All of it is
human-readable JSON that can be edited or deleted.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

MAX_BINARIES = 200
HINT_LIMIT = 400


def dir_path(config=None):
    config = config or {}
    override = config.get('agent_memory_dir') or os.environ.get('MODELLENS_MEMORY_DIR')
    if override:
        return Path(override)
    return Path(__file__).resolve().parent / 'runs' / 'agent-memory'


def _file(config, name):
    return dir_path(config) / f'{name}.json'


def load(config, name):
    try:
        data = json.loads(_file(config, name).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save(config, name, data):
    path = _file(config, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    if len(data) > MAX_BINARIES:
        keep = sorted(data.items(),
                      key=lambda item: str((item[1] or {}).get('updated_at', '')),
                      reverse=True)[:MAX_BINARIES]
        data = dict(keep)
    temporary = path.with_suffix('.json.tmp')
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding='utf-8')
    os.replace(temporary, path)


def summarize(state):
    tools = {}
    for evidence in state.get('evidence') or []:
        slot = tools.setdefault(str(evidence.get('tool')), {'ok': 0, 'fail': 0})
        slot['ok' if evidence.get('ok') else 'fail'] += 1
    gate = {}
    for item in state.get('protocol_feedback') or []:
        if isinstance(item, dict) and item.get('error') == 'gate_rejected':
            reason = str(item.get('reason'))
            gate[reason] = gate.get(reason, 0) + 1
    return {'tools': tools, 'gate': gate, 'status': state.get('status'),
            'round': state.get('round'), 'tool_calls': state.get('tool_calls'),
            'review': (state.get('review') or {}).get('status')}


def remember(state, config=None):
    """Merge this run's facts into the per-binary record. Never raises."""
    config = config or {}
    if not config.get('agent_memory', True) or state.get('memory_recorded'):
        return None
    key = str(state.get('binary_sha256') or '').lower()
    if not key:
        return None
    try:
        data = load(config, 'binaries')
        current = data.get(key) or {}
        summary = summarize(state)
        tools = current.get('tools') or {}
        for name, counts in summary['tools'].items():
            slot = tools.setdefault(name, {'ok': 0, 'fail': 0})
            slot['ok'] = int(slot.get('ok') or 0) + counts['ok']
            slot['fail'] = int(slot.get('fail') or 0) + counts['fail']
        gate = current.get('gate') or {}
        for reason, count in summary['gate'].items():
            gate[reason] = int(gate.get(reason) or 0) + count
        data[key] = {'runs': int(current.get('runs') or 0) + 1, 'tools': tools, 'gate': gate,
                     'last_status': summary['status'], 'last_review': summary['review'],
                     'last_round': summary['round'], 'last_tool_calls': summary['tool_calls'],
                     'updated_at': time.strftime('%Y-%m-%d %H:%M:%S')}
        save(config, 'binaries', data)
        state['memory_recorded'] = True
        return data[key]
    except (OSError, ValueError, TypeError):
        return None


def hint(state, config=None):
    """A short, factual note about earlier runs on this binary. Empty when unknown."""
    config = config or {}
    if not config.get('agent_memory_hints', True):
        return ''
    key = str(state.get('binary_sha256') or '').lower()
    if not key:
        return ''
    try:
        record = (load(config, 'binaries') or {}).get(key)
    except (OSError, ValueError):
        return ''
    if not record:
        return ''
    tools = record.get('tools') or {}
    worked = sorted((int(value.get('ok') or 0), name) for name, value in tools.items()
                    if int(value.get('ok') or 0))
    failed = sorted((int(value.get('fail') or 0), name) for name, value in tools.items()
                    if int(value.get('fail') or 0))
    parts = [f"本二进制此前运行 {record.get('runs', 0)} 次"]
    if worked:
        parts.append('成功取证的工具：' + '、'.join(f'{name}×{count}' for count, name in worked[-4:]))
    if failed:
        parts.append('失败的工具：' + '、'.join(f'{name}×{count}' for count, name in failed[-3:]))
    gate = record.get('gate') or {}
    if gate:
        parts.append('曾被闸门拒绝：' + '、'.join(
            f'{reason}×{count}' for reason, count in sorted(gate.items())[:3]))
    if record.get('last_review'):
        parts.append(f"上次结论：{record['last_review']}")
    return '；'.join(parts)[:HINT_LIMIT]

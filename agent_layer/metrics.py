"""Small, auditable run metrics for the agent loop."""
from __future__ import annotations

import time


def summarize(state, now=None):
    """Return wall-clock, first-evidence and tool-loop metrics."""
    from agent_layer import online_policy
    now = time.time() if now is None else now
    evidence = state.get('evidence') or []
    successful = [item for item in evidence if item.get('ok')]
    analysis = [item for item in successful
                if item.get('tool') not in {'functions', 'string_page'}]
    times = []
    for item in analysis:
        value = item.get('finished_at') or item.get('time')
        if isinstance(value, (int, float)):
            times.append(value)
    started = state.get('started_at')
    if not isinstance(started, (int, float)):
        started = now
    first = min(times) if times else None
    mode = state.get('mode')
    usage_events = [e for e in (state.get('model_usage') or []) if isinstance(e, dict)]
    prompt_metrics = [e for e in (state.get('prompt_metrics') or []) if isinstance(e, dict)]
    online = online_policy.counts(state)
    return {
        'elapsed_seconds': round(max(0.0, now - started), 2),
        'time_to_first_evidence_seconds': (round(max(0.0, first - started), 2)
                                           if first is not None else None),
        'model_rounds': int(state.get('round') or 0),
        'tool_calls': int(state.get('tool_calls') or 0),
        'failed_tool_calls': sum(1 for item in evidence if not item.get('ok')),
        'human_interventions': 0 if mode == 'api' else (1 if mode else 0),
        'model_usage': {
            'calls': len(usage_events),
            'calls_with_usage': sum(1 for e in usage_events if not e.get('usage_missing')),
            'calls_missing_usage': sum(1 for e in usage_events if e.get('usage_missing')),
            'prompt_tokens': sum(int(e.get('prompt_tokens') or 0) for e in usage_events),
            'completion_tokens': sum(int(e.get('completion_tokens') or 0) for e in usage_events),
            'total_tokens': sum(int(e.get('total_tokens') or 0) for e in usage_events),
        },
        'prompt': {
            'requests': len(prompt_metrics),
            'system_chars_total': sum(int(e.get('system_chars') or 0) for e in prompt_metrics),
            'user_chars_total': sum(int(e.get('user_chars') or 0) for e in prompt_metrics),
            'total_chars_total': sum(int(e.get('total_chars') or 0) for e in prompt_metrics),
            'max_total_chars': max((int(e.get('total_chars') or 0) for e in prompt_metrics), default=0),
        },
        'online': {
            **online,
            'cost_upper_bound_cny': online_policy.cost_upper_bound_cny(state),
        },
        'finish_normalizations': len(state.get('finish_normalizations') or []),
    }

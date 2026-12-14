"""Small, auditable run metrics for the agent loop."""
from __future__ import annotations

import time


def summarize(state, now=None):
    """Return wall-clock, first-evidence and tool-loop metrics."""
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
    return {
        'elapsed_seconds': round(max(0.0, now - started), 2),
        'time_to_first_evidence_seconds': (round(max(0.0, first - started), 2)
                                           if first is not None else None),
        'model_rounds': int(state.get('round') or 0),
        'tool_calls': int(state.get('tool_calls') or 0),
        'failed_tool_calls': sum(1 for item in evidence if not item.get('ok')),
        'human_interventions': 0 if mode == 'api' else (1 if mode else 0),
    }

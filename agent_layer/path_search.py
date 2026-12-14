"""Exhaustive planner over a small, explicit tool-action portfolio.

This is a bounded global search over subsets of a fixed action set. It is not a
search over every possible tool sequence or a learned policy; it gives the agent
a cost-aware plan that it may follow or revise with new evidence.
"""
from __future__ import annotations

ACTIONS = {
    'candidate_queue': {'seconds': 1.5, 'coverage': 0.15, 'requires_mango': False},
    'classify_source': {'seconds': 0.2, 'coverage': 0.20, 'requires_mango': False},
    'extract_chains': {'seconds': 1.5, 'coverage': 0.35, 'requires_mango': False},
    'entry_role': {'seconds': 0.2, 'coverage': 0.20, 'requires_mango': False},
    'decompile': {'seconds': 0.5, 'coverage': 0.10, 'requires_mango': False},
    'callers': {'seconds': 0.3, 'coverage': 0.10, 'requires_mango': False},
    'mango_focused': {'seconds': 120.0, 'coverage': 0.40, 'requires_mango': True},
    'mango_full': {'seconds': 1800.0, 'coverage': 0.50, 'requires_mango': True},
}
ORDER = tuple(ACTIONS)
# One model decision round costs more than the tool itself. This keeps the
# planner from pretending a three-tool plan costs only a few seconds.
MODEL_STEP_SECONDS = 2.0


def required_actions(objective, seeded):
    required = {'extract_chains', 'entry_role'}
    if objective != 'fast':
        required.add('callers')
        required.add('classify_source')
    if not seeded:
        required.add('candidate_queue')
        required.add('decompile')
    return required


def should_use_plan(objective):
    """Pilot policy: planning helped accurate, hurt balanced/fast."""
    return objective == 'accurate'


def search(objective='balanced', time_budget=None, allow_mango=False, seeded=False):
    """Enumerate all action subsets and return the best bounded plan."""
    best = None
    available = tuple(name for name in ORDER
                      if not (seeded and name == 'candidate_queue'))
    count = len(available)
    required = required_actions(objective, seeded)
    for mask in range(1 << count):
        selected = {available[index] for index in range(count) if mask & (1 << index)}
        if not required <= selected:
            continue
        if any(ACTIONS[name]['requires_mango'] and not allow_mango for name in selected):
            continue
        seconds = (sum(ACTIONS[name]['seconds'] for name in selected)
                   + len(selected) * MODEL_STEP_SECONDS)
        if time_budget is not None and seconds > time_budget:
            continue
        coverage = min(1.0, sum(ACTIONS[name]['coverage'] for name in selected))
        if objective == 'fast':
            score = (-seconds, coverage)
        elif objective in {'accurate', 'maximum'}:
            score = (coverage, -seconds)
        else:
            score = (coverage / seconds if seconds else 0, coverage)
        candidate = {'actions': [name for name in available if name in selected],
                     'seconds': round(seconds, 2),
                     'coverage': round(coverage, 2),
                     'objective': objective,
                     'feasible': True,
                     'score': score}
        if best is None or candidate['score'] > best['score']:
            best = candidate
    if best is None:
        return {'actions': [], 'seconds': 0.0, 'coverage': 0.0,
                'objective': objective, 'feasible': False,
                'reason': 'no action subset fits the budget'}
    best.pop('score', None)
    return best

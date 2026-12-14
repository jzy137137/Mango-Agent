"""Small, explicit cost model for bounded agent strategy selection.

The estimates are deliberately coarse and come from seeded pilot runs, not from
a learned model. ``choose_strategy`` exhaustively checks a finite portfolio; it
is a bounded search, not a proof of a global optimum over all possible tool
sequences.
"""
from __future__ import annotations

PROFILE_COSTS = {
    'fast': {'seconds': 8.9, 'tool_calls': 6.5, 'coverage': 0.55},
    'balanced': {'seconds': 10.5, 'tool_calls': 9.0, 'coverage': 0.70},
    'accurate': {'seconds': 16.8, 'tool_calls': 8.5, 'coverage': 0.85},
    'maximum': {'seconds': 20.9, 'tool_calls': 18.75, 'coverage': 0.90},
}

STRATEGIES = (
    {'name': 'quick_static', 'objective': 'fast', 'seconds': 9.0,
     'coverage': 0.55, 'requires_mango': False},
    {'name': 'balanced_static', 'objective': 'balanced', 'seconds': 11.0,
     'coverage': 0.70, 'requires_mango': False},
    {'name': 'deep_static', 'objective': 'accurate', 'seconds': 16.0,
     'coverage': 0.85, 'requires_mango': False},
    {'name': 'maximum_static', 'objective': 'maximum', 'seconds': 20.0,
     'coverage': 0.90, 'requires_mango': False},
    {'name': 'mango_focused', 'objective': 'maximum', 'seconds': 120.0,
     'coverage': 0.90, 'requires_mango': True},
    {'name': 'mango_full', 'objective': 'maximum', 'seconds': 1800.0,
     'coverage': 0.95, 'requires_mango': True},
)


def estimate(objective):
    try:
        return dict(PROFILE_COSTS[objective])
    except KeyError:
        raise ValueError('unknown objective') from None


def choose_strategy(objective='balanced', time_budget=None, allow_mango=False):
    """Choose one strategy from the finite portfolio under the time budget."""
    feasible = [item for item in STRATEGIES
                if (allow_mango or not item['requires_mango'])
                and (time_budget is None or item['seconds'] <= time_budget)]
    if not feasible:
        return {'name': 'quick_static', 'objective': 'fast', 'seconds': 9.0,
                'coverage': 0.55, 'requires_mango': False, 'feasible': False}
    if objective == 'fast':
        chosen = min(feasible, key=lambda item: (item['seconds'], -item['coverage']))
    elif objective in {'accurate', 'maximum'}:
        chosen = max(feasible, key=lambda item: (item['coverage'], -item['seconds']))
    else:
        chosen = max(feasible, key=lambda item: (item['coverage'] / item['seconds'],
                                                 item['coverage']))
    result = dict(chosen)
    result['feasible'] = True
    return result


def adjust_objective(objective='balanced', time_budget=None, allow_mango=False):
    """Downgrade an objective to the best objective that fits the budget."""
    chosen = choose_strategy(objective, time_budget, allow_mango)
    return chosen['objective'], chosen

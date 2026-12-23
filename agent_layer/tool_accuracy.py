"""Deterministic scoring for the cloud tool-selection / protocol accuracy set.

Labels live in the eval JSON under ``labels`` and describe objective expectations:

    expected_tools_all   tools that must each appear in the evidence ledger
    expected_tools_any   at least one of these must appear (optional)
    forbidden_tools      tools that must NOT appear (optional)
    allowed_tools        tools considered valid for the task (tool precision)
    arg_checks           [{tool, field, equals|in|nonempty}]  (any call may satisfy)
    expected_review_statuses (optional; informational in this scorer)

The scorer never calls a model or tool. It only reads the run's state/evidence
and computes precision/recall/argument/protocol metrics against the labels.
"""
from __future__ import annotations


def _tool_calls(evidence):
    return [e for e in (evidence or []) if isinstance(e, dict) and e.get('tool')]


def _check_arg(evidence, check):
    if 'any_of' in check:
        return any(_check_arg(evidence, sub) for sub in (check.get('any_of') or []))
    tool = check.get('tool')
    field = check.get('field')
    for e in _tool_calls(evidence):
        if e.get('tool') != tool:
            continue
        args = e.get('args') or {}
        if field not in args:
            continue
        value = args.get(field)
        if 'equals' in check and value == check['equals']:
            return True
        if 'in' in check and value in check['in']:
            return True
        if check.get('nonempty') and value not in (None, ''):
            return True
        if not any(k in check for k in ('equals', 'in', 'nonempty')):
            return True
    return False


def evaluate(labels, tools_used, evidence, *, status=None, json_valid_rate=None,
             failed_tools=0, gate_rejections=0, json_repairs=0, review_status=None):
    labels = labels or {}
    called = list(dict.fromkeys(tools_used or []))
    allowed = labels.get('allowed_tools')
    precision = None
    if allowed and called:
        precision = round(sum(1 for t in called if t in set(allowed)) / len(called), 3)

    expected_all = labels.get('expected_tools_all') or []
    required_hits = [t for t in expected_all if t in called]
    required_recall = (round(len(required_hits) / len(expected_all), 3)
                       if expected_all else None)

    any_of = labels.get('expected_tools_any') or []
    any_of_hit = bool(set(any_of) & set(called)) if any_of else None

    forbidden = labels.get('forbidden_tools') or []
    forbidden_hit = [t for t in forbidden if t in called]

    arg_checks = labels.get('arg_checks') or []
    arg_results = [{'tool': c.get('tool'), 'field': c.get('field'),
                    'ok': bool(_check_arg(evidence, c))} for c in arg_checks]
    arg_accuracy = (round(sum(1 for r in arg_results if r['ok']) / len(arg_results), 3)
                    if arg_results else None)

    criteria = {
        'completed': status == 'completed',
        'required_tools': (required_recall == 1.0) if required_recall is not None else True,
        'any_of': any_of_hit if any_of_hit is not None else True,
        'no_forbidden_tools': not forbidden_hit,
        'args': (arg_accuracy == 1.0) if arg_accuracy is not None else True,
        'json_first_pass': (json_valid_rate == 1.0) if json_valid_rate is not None else True,
        'no_failed_tools': failed_tools == 0,
        'no_gate_rejections': gate_rejections == 0,
    }
    pass_at_1 = all(criteria.values())
    protocol_pass = (status == 'completed' and (json_valid_rate in (None, 1.0))
                     and failed_tools == 0 and gate_rejections == 0)
    return {
        'tool_precision': precision,
        'required_tool_recall': required_recall,
        'required_tools_hit': required_hits,
        'required_tools_missed': [t for t in expected_all if t not in called],
        'any_of_hit': any_of_hit,
        'forbidden_tools_hit': forbidden_hit,
        'arg_checks': arg_results,
        'arg_accuracy': arg_accuracy,
        'protocol_pass': protocol_pass,
        'pass_at_1': pass_at_1,
        'criteria': criteria,
        'called_tools': called,
        'review_status': review_status,
    }


def summarize(results):
    """Aggregate per-task accuracy dicts into overall metrics."""
    results = [r for r in (results or []) if isinstance(r, dict)]
    if not results:
        return {}
    def mean(key):
        values = [r[key] for r in results if r.get(key) is not None]
        return round(sum(values) / len(values), 3) if values else None
    return {
        'tasks': len(results),
        'pass_at_1': sum(1 for r in results if r.get('pass_at_1')),
        'pass_at_1_rate': round(sum(1 for r in results if r.get('pass_at_1')) / len(results), 3),
        'protocol_pass': sum(1 for r in results if r.get('protocol_pass')),
        'protocol_pass_rate': round(sum(1 for r in results if r.get('protocol_pass')) / len(results), 3),
        'mean_tool_precision': mean('tool_precision'),
        'mean_required_tool_recall': mean('required_tool_recall'),
        'mean_arg_accuracy': mean('arg_accuracy'),
        'any_of_hit_rate': (round(sum(1 for r in results if r.get('any_of_hit')) /
                                  max(1, sum(1 for r in results if r.get('any_of_hit') is not None)), 3)),
    }

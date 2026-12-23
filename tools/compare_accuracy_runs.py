"""Compare two full accuracy runs (R0 vs R1) and emit a Markdown/JSON report."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def _load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def _tool_view(record):
    s = record.get('summary') or {}
    a = s.get('accuracy') or {}
    return {
        'tasks': s.get('tasks'), 'completed': s.get('completed'),
        'model_requests': s.get('model_requests_total'),
        'total_tokens': s.get('total_tokens_total'),
        'seconds_wall': s.get('seconds_total_wall'),
        'pass_at_1_rate': a.get('pass_at_1_rate'),
        'protocol_pass_rate': a.get('protocol_pass_rate'),
        'mean_tool_precision': a.get('mean_tool_precision'),
        'mean_required_tool_recall': a.get('mean_required_tool_recall'),
        'mean_arg_accuracy': a.get('mean_arg_accuracy'),
        'any_of_hit_rate': a.get('any_of_hit_rate'),
        'failed_tools': s.get('failed_tools_total'),
        'gate_rejections': s.get('gate_rejections_total'),
        'json_valid_rate_mean': s.get('json_valid_rate_mean'),
    }


def _finding_view(record):
    s = record.get('summary') or {}
    return {k: s.get(k) for k in (
        'truth_n', 'tp', 'fn', 'recall', 'negatives_n', 'fp', 'tn',
        'false_positive_rate', 'precision', 'f1', 'supported_cases',
        'evidence_verified_n', 'evidence_verified_rate', 'completed', 'errors',
        'model_requests_total', 'prompt_tokens_total', 'completion_tokens_total',
        'total_tokens_total', 'tool_calls_total', 'seconds_total_wall')}


def compare(tool0, tool1, finding0, finding1, esc0=None, esc1=None):
    t0, t1 = _tool_view(tool0), _tool_view(tool1)
    f0, f1 = _finding_view(finding0), _finding_view(finding1)
    diff = {}
    for k in ('pass_at_1_rate', 'protocol_pass_rate', 'mean_tool_precision',
              'mean_required_tool_recall', 'mean_arg_accuracy', 'any_of_hit_rate'):
        if t0.get(k) is not None and t1.get(k) is not None:
            diff[k] = round(t1[k] - t0[k], 3)
    for k in ('recall', 'precision', 'f1', 'false_positive_rate',
              'evidence_verified_rate'):
        if f0.get(k) is not None and f1.get(k) is not None:
            diff[k] = round(f1[k] - f0[k], 4)
    # per-case changes (finding and tool)
    tool_changes = []
    r0 = {r['task_id']: r for r in tool0.get('runs') or []}
    for r in tool1.get('runs') or []:
        prev = r0.get(r['task_id'])
        if prev is None:
            continue
        a0 = prev.get('accuracy') or {}
        a1 = r.get('accuracy') or {}
        if bool(a0.get('pass_at_1')) != bool(a1.get('pass_at_1')):
            tool_changes.append({'task': r['task_id'],
                                 'r0': bool(a0.get('pass_at_1')),
                                 'r1': bool(a1.get('pass_at_1'))})
    finding_changes = []
    f0r = {r['case']: r for r in finding0.get('runs') or []}
    for r in finding1.get('runs') or []:
        prev = f0r.get(r['case'])
        if prev is None or r.get('label') == 'negative':
            continue
        a, b = bool(prev.get('supported_at_truth')), bool(r.get('supported_at_truth'))
        if a != b:
            finding_changes.append({'case': r['case'],
                                    'r0_supported': a, 'r1_supported': b})
    return {
        'tool': {'r0': t0, 'r1': t1, 'delta_r1_minus_r0': diff,
                 'per_task_changes': tool_changes},
        'finding': {'r0': f0, 'r1': f1, 'delta_r1_minus_r0': diff,
                    'per_case_changes': finding_changes},
        'escalation': {'r0': _finding_view(esc0) if esc0 else None,
                       'r1': _finding_view(esc1) if esc1 else None},
        'combined_recall': {
            'r0': round((f0['tp'] + (esc0 or {}).get('summary', {}).get('tp', 0)) / f0['truth_n'], 4)
            if esc0 else None,
            'r1': round((f1['tp'] + (esc1 or {}).get('summary', {}).get('tp', 0)) / f1['truth_n'], 4)
            if esc1 else None,
        } if esc0 is not None else None,
    }


def render(comp):
    lines = ['# Accuracy R0 vs R1 comparison', '', '## Tool/protocol', '',
             '| metric | R0 | R1 | Δ R1-R0 |', '|---|---:|---:|---:|']
    for k in ('pass_at_1_rate', 'protocol_pass_rate', 'mean_tool_precision',
              'mean_required_tool_recall', 'mean_arg_accuracy', 'any_of_hit_rate'):
        lines.append(f"| {k} | {comp['tool']['r0'].get(k)} | {comp['tool']['r1'].get(k)} | {comp['tool']['delta_r1_minus_r0'].get(k)} |")
    lines += ['', '## Finding', '', '| metric | R0 | R1 | Δ R1-R0 |', '|---|---:|---:|---:|']
    for k in ('truth_n', 'tp', 'recall', 'negatives_n', 'fp', 'false_positive_rate',
              'precision', 'f1', 'evidence_verified_rate', 'completed', 'model_requests_total',
              'total_tokens_total', 'seconds_total_wall'):
        lines.append(f"| {k} | {comp['finding']['r0'].get(k)} | {comp['finding']['r1'].get(k)} | {comp['finding']['delta_r1_minus_r0'].get(k)} |")
    if comp.get('combined_recall'):
        lines += ['', f"Combined recall (baseline + escalation): R0={comp['combined_recall']['r0']}, R1={comp['combined_recall']['r1']}"]
    lines += ['', '## Changes', '',
              f"- tool per-task pass changes: {comp['tool']['per_task_changes']}",
              f"- finding per-case truth changes: {comp['finding']['per_case_changes']}",
              '', '## Escalation', '', '```json',
              json.dumps(comp.get('escalation'), ensure_ascii=False, indent=2), '```']
    return '\n'.join(lines) + '\n'


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--tool-r0', required=True)
    p.add_argument('--tool-r1', required=True)
    p.add_argument('--finding-r0', required=True)
    p.add_argument('--finding-r1', required=True)
    p.add_argument('--esc-r0', default='')
    p.add_argument('--esc-r1', default='')
    p.add_argument('--out-json', default='')
    p.add_argument('--out-md', default='')
    args = p.parse_args()
    comp = compare(_load(args.tool_r0), _load(args.tool_r1),
                   _load(args.finding_r0), _load(args.finding_r1),
                   _load(args.esc_r0) if args.esc_r0 else None,
                   _load(args.esc_r1) if args.esc_r1 else None)
    md = render(comp)
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(comp, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if args.out_md:
        Path(args.out_md).write_text(md, encoding='utf-8')
    print(md)


if __name__ == '__main__':
    main()

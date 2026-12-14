"""Deterministic protocol-level comparison of the routed and unrouted agent.

This is not a firmware or model-quality benchmark. It fixes a small set of tasks
and compares what the router would hand to the single-agent loop against a
baseline that has every built-in read-only tool and the global budget. The
purpose is to catch scope regressions (tool surface, budget, clarification and
local-execute leakage) before spending money on real IDA/model runs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import agent
from agent_layer import route

SCHEMA = 'agent-router-eval/1'
DEFAULT_CONFIG = {'max_rounds': 6, 'max_tool_calls': 16}


def _draft(prompt):
    assert 'Workflows:' in prompt
    return {'schema': 'agent-route/1', 'workflow': 'autonomous_static_analysis',
            'focus': 'cmdi', 'reason': 'synthetic draft for evaluation'}


SCENARIOS = (
    {'id': 'review-results', 'goal': '审查已有候选', 'inputs': {'results': 'mango.json'},
     'expected': 'candidate_review', 'expected_focus': 'general'},
    {'id': 'batch-system', 'goal': '批量检查所有 system 调用',
     'inputs': {'binary': 'fw.elf'}, 'expected': 'batch_candidate_review',
     'expected_focus': 'cmdi'},
    {'id': 'explore-cmdi', 'goal': '自主寻找命令注入',
     'inputs': {'binary': 'fw.elf'}, 'expected': 'autonomous_static_analysis',
     'expected_focus': 'cmdi'},
    {'id': 'overflow-batch', 'goal': '批量检查 strcpy 缓冲区溢出',
     'inputs': {'binary': 'fw.elf'}, 'expected': 'batch_candidate_review',
     'expected_focus': 'overflow'},
    {'id': 'ambiguous', 'goal': '帮我看看', 'inputs': {}, 'expected': None,
     'expected_executable': False},
    {'id': 'missing-binary', 'goal': '自主寻找命令注入', 'inputs': {},
     'expected': 'autonomous_static_analysis', 'expected_executable': False},
    {'id': 'draft-resolves', 'goal': '帮我看看', 'inputs': {'binary': 'fw.elf'},
     'expected': 'autonomous_static_analysis', 'draft': _draft},
    {'id': 'explicit-review', 'goal': '随便', 'inputs': {
        'workflow': 'candidate_review', 'results': 'mango.json'},
     'expected': 'candidate_review'},
)


def _baseline(config):
    return {
        'workflow': None,
        'tool_allowlist': sorted(dict.fromkeys(
            list(agent.TOOLS) + list(getattr(agent, 'LOCAL_TOOLS', {})))),
        'max_rounds': config['max_rounds'],
        'max_tool_calls': config['max_tool_calls'],
    }


def run(config=None):
    """Run the fixed scenarios and return rows plus aggregate metrics."""
    config = dict(DEFAULT_CONFIG if config is None else config)
    baseline = _baseline(config)
    capabilities = route.capabilities()
    local_execute = {name for name, meta in capabilities.items()
                     if meta['risk'] != 'read_only'}
    rows = []
    for scenario in SCENARIOS:
        planned = route.plan(scenario['goal'], config=config,
                             draft=scenario.get('draft'), **scenario['inputs'])
        routed_tools = list(planned['tool_allowlist'])
        violations = sorted(set(routed_tools) & local_execute)
        expected_executable = scenario.get('expected_executable', True)
        executable = route.is_executable(planned)
        rows.append({
            'id': scenario['id'],
            'goal': scenario['goal'],
            'expected_workflow': scenario['expected'],
            'workflow': planned['workflow'],
            'correct': planned['workflow'] == scenario['expected'],
            'expected_focus': scenario.get('expected_focus'),
            'focus': planned['focus'],
            'focus_correct': (scenario.get('expected_focus') is None
                              or planned['focus'] == scenario['expected_focus']),
            'executable': executable,
            'expected_executable': expected_executable,
            'clarified': bool(planned['requires_user_input']),
            'source': planned['source'],
            'baseline_tools': len(baseline['tool_allowlist']),
            'routed_tools': len(routed_tools),
            'tool_reduction': len(baseline['tool_allowlist']) - len(routed_tools),
            'baseline_tool_calls': baseline['max_tool_calls'],
            'routed_tool_calls': planned['limits']['max_tool_calls'],
            'local_execute_violations': violations,
        })
    executable_rows = [row for row in rows if row['executable']]
    metrics = {
        'scenarios': len(rows),
        'route_correct': sum(row['correct'] for row in rows),
        'route_accuracy': (sum(row['correct'] for row in rows) / len(rows)),
        'focus_correct': sum(row['focus_correct'] for row in rows),
        'executable': len(executable_rows),
        'clarification_required': sum(row['clarified'] for row in rows),
        'baseline_tool_count': len(baseline['tool_allowlist']),
        'avg_tool_reduction_executable': (
            sum(row['tool_reduction'] for row in executable_rows) / len(executable_rows)
            if executable_rows else 0.0),
        'local_execute_violations': sum(len(row['local_execute_violations']) for row in rows),
        'baseline_max_tool_calls': baseline['max_tool_calls'],
        'routed_max_tool_calls': sorted({row['routed_tool_calls'] for row in rows}),
    }
    return {'schema': SCHEMA, 'config': config, 'baseline': baseline,
            'scenarios': rows, 'metrics': metrics}


def render_markdown(result):
    """Render a compact human-readable comparison."""
    metrics = result['metrics']
    lines = [
        '# Agent router evaluation',
        '',
        'Protocol-level only: fixed synthetic tasks, no IDA/model calls.',
        '',
        f"- scenarios: {metrics['scenarios']}",
        f"- route correct: {metrics['route_correct']}/{metrics['scenarios']}",
        f"- focus correct: {metrics['focus_correct']}/{metrics['scenarios']}",
        f"- executable: {metrics['executable']}",
        f"- clarification required: {metrics['clarification_required']}",
        f"- baseline tool surface: {metrics['baseline_tool_count']}",
        f"- avg tool reduction (executable): {metrics['avg_tool_reduction_executable']:.2f}",
        f"- local_execute violations: {metrics['local_execute_violations']}",
        f"- baseline max_tool_calls: {metrics['baseline_max_tool_calls']}",
        '',
        '| scenario | expected | routed | correct | executable | tools | reduction | source |',
        '|---|---|---|---:|---:|---:|---:|---|',
    ]
    for row in result['scenarios']:
        lines.append(
            f"| {row['id']} | {row['expected_workflow'] or 'clarify'} "
            f"| {row['workflow'] or 'clarify'} | {'yes' if row['correct'] else 'no'} "
            f"| {'yes' if row['executable'] else 'no'} | {row['routed_tools']} "
            f"| {row['tool_reduction']} | {row['source']} |")
    return '\n'.join(lines) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Run the router protocol evaluation.')
    parser.add_argument('--json', action='store_true', help='print JSON instead of Markdown')
    parser.add_argument('--write', help='write the report to this path')
    args = parser.parse_args(argv)
    result = run()
    text = (json.dumps(result, ensure_ascii=False, indent=2) if args.json
            else render_markdown(result))
    if args.write:
        target = Path(args.write)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding='utf-8')
        print('Evaluation written:', target)
    print(text)


if __name__ == '__main__':
    main()

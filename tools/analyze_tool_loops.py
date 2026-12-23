"""Summarize agent tool-loop evidence from accuracy eval records (no API).

Shows the teacher-required iterative tool use: rounds, tool calls, tool
frequency and example tool sequences for DeepSeek+Ghidra runs.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def analyze(record_path):
    rec = json.loads(Path(record_path).read_text(encoding='utf-8'))
    api_runs = [r for r in rec.get('runs', []) if not r.get('prefiltered')]
    rounds = Counter()
    tools_n = Counter()
    tool_freq = Counter()
    sequences = Counter()
    supported_multi = []
    for r in api_runs:
        rnd = r.get('rounds') or 0
        tc = r.get('tool_calls') or 0
        rounds[rnd] += 1
        tools_n[tc] += 1
        if (r.get('truth_supported') or r.get('non_truth_supported')) and rnd > 2:
            supported_multi.append({'case': r.get('case') or r.get('name'),
                                    'rounds': rnd, 'tool_calls': tc})
        rd = r.get('run_dir')
        if rd and (Path(rd) / 'state.json').is_file():
            state = json.loads((Path(rd) / 'state.json').read_text(encoding='utf-8'))
            seq = [e.get('tool') for e in state.get('evidence') or [] if e.get('ok')]
            sequences[tuple(seq)] += 1
            for t in seq:
                tool_freq[t] += 1
    n = len(api_runs)
    return {
        'record': str(record_path), 'label': rec.get('label'),
        'api_cases': n,
        'model_requests': sum((r.get('model_requests') or 0) for r in api_runs),
        'tool_calls': sum((r.get('tool_calls') or 0) for r in api_runs),
        'mean_rounds': round(sum((r.get('rounds') or 0) for r in api_runs) / n, 2) if n else None,
        'mean_tool_calls': round(sum((r.get('tool_calls') or 0) for r in api_runs) / n, 2) if n else None,
        'rounds_distribution': dict(sorted(rounds.items())),
        'tool_calls_distribution': dict(sorted(tools_n.items())),
        'tool_usage': tool_freq.most_common(),
        'supported_needing_more_than_2_rounds': supported_multi,
        'example_tool_sequences': [
            {'n': count, 'sequence': list(seq)} for seq, count in sequences.most_common(8)],
    }


def render(results):
    lines = ['# Agent tool-loop evidence (DeepSeek + Ghidra)', '']
    for d in results:
        lines += [f"## {d['label']}", '',
                  '```json', json.dumps({k: d[k] for k in (
                      'api_cases', 'model_requests', 'tool_calls', 'mean_rounds',
                      'mean_tool_calls', 'rounds_distribution', 'tool_calls_distribution',
                      'supported_needing_more_than_2_rounds')}, ensure_ascii=False, indent=2),
                  '```', '',
                  'Tool usage: `' + ', '.join(f'{k}={v}' for k, v in d['tool_usage']) + '`', '',
                  'Example tool sequences:', '']
        for item in d['example_tool_sequences']:
            lines.append(f"- ({item['n']} runs) `{' -> '.join(item['sequence'])}`")
        lines.append('')
    return '\n'.join(lines) + '\n'


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--record', action='append', required=True)
    p.add_argument('--out-json', default=str(ROOT / 'bench' / 'agent-tool-loop-stats-ghidra-20261223.json'))
    p.add_argument('--out-md', default=str(ROOT / 'bench' / 'agent-tool-loop-stats-ghidra-20261223.md'))
    args = p.parse_args()
    results = [analyze(r) for r in args.record]
    Path(args.out_json).write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    Path(args.out_md).write_text(render(results), encoding='utf-8')
    print(json.dumps([{k: d[k] for k in ('label', 'api_cases', 'model_requests', 'tool_calls',
                                        'mean_rounds', 'mean_tool_calls')} for d in results],
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

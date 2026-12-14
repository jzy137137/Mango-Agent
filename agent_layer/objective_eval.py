"""Run a small objective comparison for seeded agent reviews.

This is a pilot harness, not a benchmark of the full 35-CVE truth set. It calls
``agent.py auto`` for each case/objective, then groups supported outcomes by
case label. Non-truth cases may still be real vulnerabilities outside NVD, so
``negative_supported`` is a review flag, not a proven false positive.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN_DIR = re.compile(r'^Run directory:\s*(.+?)\s*$', re.MULTILINE)


def parse_run_dir(output):
    matches = RUN_DIR.findall(output or '')
    return Path(matches[-1]) if matches else None


def summarize(results):
    summary = {}
    for result in results:
        objective = result.get('objective') or 'unknown'
        bucket = summary.setdefault(objective, {
            'runs': 0, 'cmdi_runs': 0, 'cmdi_supported': 0,
            'negative_runs': 0, 'negative_supported': 0,
            'rounds': 0, 'tool_calls': 0, 'seconds': 0.0,
        })
        bucket['runs'] += 1
        bucket['rounds'] += int(result.get('round') or 0)
        bucket['tool_calls'] += int(result.get('tool_calls') or 0)
        bucket['seconds'] += float(result.get('seconds') or 0)
        label = result.get('label')
        supported = result.get('review_status') == 'supported'
        if label == 'cmdi':
            bucket['cmdi_runs'] += 1
            bucket['cmdi_supported'] += int(supported)
        elif label == 'negative':
            bucket['negative_runs'] += 1
            bucket['negative_supported'] += int(supported)
    for bucket in summary.values():
        runs = bucket['runs'] or 1
        bucket['avg_rounds'] = round(bucket['rounds'] / runs, 2)
        bucket['avg_tool_calls'] = round(bucket['tool_calls'] / runs, 2)
        bucket['avg_seconds'] = round(bucket['seconds'] / runs, 1)
    return summary


def run_one(binary, case, objective, timeout, plan=False):
    task = (f"只分析 seed 指定的函数 {case['name']} {case['address']}，"
            f"判断是否存在命令注入；按 objective 控制取证深度；"
            f"证据不足就 insufficient；最后给一个 finding。")
    cmd = [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), 'auto', task,
           '--binary', binary, '--focus', 'cmdi', '--seed', case['address'],
           '--objective', objective]
    if plan:
        cmd.append('--plan')
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=timeout)
    elapsed = round(time.monotonic() - started, 1)
    run_dir = parse_run_dir(proc.stdout)
    result = {
        'case': case['name'], 'address': case['address'], 'label': case.get('label'),
        'objective': objective, 'plan': plan, 'returncode': proc.returncode, 'seconds': elapsed,
        'run_dir': str(run_dir) if run_dir else None,
    }
    if run_dir and (run_dir / 'state.json').exists():
        state = json.loads((run_dir / 'state.json').read_text(encoding='utf-8'))
        review = state.get('review') or {}
        result.update({
            'status': state.get('status'),
            'round': state.get('round', 0),
            'tool_calls': state.get('tool_calls', 0),
            'review_status': review.get('status'),
            'findings': len(review.get('findings') or []),
        })
    else:
        result['error'] = (proc.stderr or proc.stdout or '')[-1000:]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Compare fast/balanced/accurate on seeded cases.')
    parser.add_argument('--cases', default='data/agent-objective-pilot.json')
    parser.add_argument('--binary')
    parser.add_argument('--objectives', nargs='+',
                        default=['fast', 'balanced', 'accurate', 'maximum'])
    parser.add_argument('--timeout', type=int, default=900, help='seconds per run')
    parser.add_argument('--plan', action='store_true', help='enable bounded path planning')
    parser.add_argument('--output', default='runs/agent-objective-pilot.json')
    args = parser.parse_args(argv)

    spec = json.loads((ROOT / args.cases).read_text(encoding='utf-8-sig'))
    binary = args.binary or spec.get('binary')
    if not binary:
        raise ValueError('binary is required in the cases file or --binary')
    results = []
    for objective in args.objectives:
        for case in spec['cases']:
            print(f"[{objective}] {case['name']} {case['address']} ...", flush=True)
            try:
                result = run_one(binary, case, objective, args.timeout, args.plan)
            except subprocess.TimeoutExpired:
                result = {'case': case['name'], 'address': case['address'],
                          'label': case.get('label'), 'objective': objective,
                          'error': 'timeout'}
            results.append(result)
            print(f"  -> {result.get('status')} / {result.get('review_status')} "
                  f"rounds={result.get('round')} tools={result.get('tool_calls')}", flush=True)
    payload = {'cases': args.cases, 'binary': binary,
               'objectives': args.objectives, 'plan': args.plan, 'results': results,
               'summary': summarize(results)}
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(payload['summary'], ensure_ascii=False, indent=2))
    print('wrote', output)


if __name__ == '__main__':
    main()

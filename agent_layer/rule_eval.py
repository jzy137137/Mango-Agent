"""Rule-only Study baseline for the same seeded cases as the agent pilot.

This runs ``agent.py study`` without a model and records the rule/keep outcome.
Rule keep means the deterministic chain filter retained a chain; it is not the
same semantic claim as an agent's ``supported`` finding.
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
        label = result.get('label') or 'unknown'
        bucket = summary.setdefault(label, {
            'runs': 0, 'kept': 0, 'tool_calls': 0, 'model_requests': 0,
            'seconds': 0.0,
        })
        bucket['runs'] += 1
        bucket['kept'] += int(bool(result.get('kept')))
        bucket['tool_calls'] += int(result.get('tool_calls') or 0)
        bucket['model_requests'] += int(result.get('model_requests') or 0)
        bucket['seconds'] += float(result.get('seconds') or 0)
    for bucket in summary.values():
        runs = bucket['runs'] or 1
        bucket['avg_tool_calls'] = round(bucket['tool_calls'] / runs, 1)
        bucket['avg_seconds'] = round(bucket['seconds'] / runs, 1)
    return summary


def run_one(binary, case, timeout):
    cmd = [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), 'study',
           binary, '--address', case['address']]
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=timeout)
    elapsed = round(time.monotonic() - started, 1)
    run_dir = parse_run_dir(proc.stdout)
    result = {
        'case': case['name'], 'address': case['address'],
        'label': case.get('label'), 'returncode': proc.returncode,
        'seconds': elapsed, 'run_dir': str(run_dir) if run_dir else None,
    }
    if run_dir and (run_dir / 'state.json').exists():
        state = json.loads((run_dir / 'state.json').read_text(encoding='utf-8'))
        keep = {}
        if (run_dir / 'keep.json').exists():
            keep = json.loads((run_dir / 'keep.json').read_text(encoding='utf-8'))
        result.update({
            'status': state.get('status'),
            'tool_calls': state.get('tool_calls', 0),
            'model_requests': state.get('model_requests', 0),
            'decision': keep.get('decision'),
            'review_status': keep.get('review_status'),
            'keep_count': keep.get('keep_count', 0),
            'chain_count': keep.get('chain_count', 0),
            'kept': keep.get('decision') == 'keep',
        })
    else:
        result['error'] = (proc.stderr or proc.stdout or '')[-1000:]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Rule-only Study baseline.')
    parser.add_argument('--cases', default='data/agent-objective-4plus5.json')
    parser.add_argument('--binary')
    parser.add_argument('--timeout', type=int, default=900)
    parser.add_argument('--output', default='runs/agent-rule-baseline.json')
    args = parser.parse_args(argv)
    spec = json.loads((ROOT / args.cases).read_text(encoding='utf-8-sig'))
    binary = args.binary or spec.get('binary')
    if not binary:
        raise ValueError('binary is required')
    results = []
    for case in spec['cases']:
        print(f"[rule] {case['name']} {case['address']} ...", flush=True)
        try:
            result = run_one(binary, case, args.timeout)
        except subprocess.TimeoutExpired:
            result = {'case': case['name'], 'address': case['address'],
                      'label': case.get('label'), 'error': 'timeout'}
        results.append(result)
        print(f"  -> {result.get('decision')} / {result.get('review_status')} "
              f"tools={result.get('tool_calls')} seconds={result.get('seconds')}", flush=True)
    payload = {'cases': args.cases, 'binary': binary,
               'results': results, 'summary': summarize(results)}
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(payload['summary'], ensure_ascii=False, indent=2))
    print('wrote', output)


if __name__ == '__main__':
    main()

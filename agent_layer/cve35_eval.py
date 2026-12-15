"""Full 35-CVE seeded evaluation for the AC15 truth set.

This is an agent-level truth evaluation: each CVE-named function is used as a
seed and the agent must produce a supported/insufficient/contradicted review.
It measures recall against the NVD function list; it does not establish exploit
validity or count non-NVD findings as false positives.
"""
from __future__ import annotations

import argparse
import concurrent.futures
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
            'runs': 0, 'supported': 0, 'insufficient': 0, 'contradicted': 0,
            'error': 0, 'seconds': 0.0, 'tool_calls': 0,
        })
        bucket['runs'] += 1
        status = result.get('review_status')
        if status == 'supported':
            bucket['supported'] += 1
        elif status == 'insufficient_evidence':
            bucket['insufficient'] += 1
        elif status == 'contradicted':
            bucket['contradicted'] += 1
        else:
            bucket['error'] += 1
        bucket['seconds'] += float(result.get('seconds') or 0)
        bucket['tool_calls'] += int(result.get('tool_calls') or 0)
    for bucket in summary.values():
        runs = bucket['runs'] or 1
        bucket['avg_seconds'] = round(bucket['seconds'] / runs, 1)
        bucket['avg_tool_calls'] = round(bucket['tool_calls'] / runs, 1)
    total = sum(item['runs'] for item in summary.values())
    supported = sum(item['supported'] for item in summary.values())
    summary['all'] = {'runs': total, 'supported': supported,
                      'recall': round(supported / total, 4) if total else None}
    return summary


def run_one(binary, case, objective, timeout, max_rounds=None, max_tools=None,
            escalate=False):
    focus = case.get('focus') or 'cmdi'
    if focus == 'cmdi':
        task = (f"只分析 seed 指定的函数 {case['name']} {case['address']}，"
                f"判断是否存在命令注入；证据不足就 insufficient；最后给一个 finding。")
    else:
        task = (f"只分析 seed 指定的函数 {case['name']} {case['address']}，"
                f"判断是否存在缓冲区溢出/越界写；证据不足就 insufficient；最后给一个 finding。")
    cmd = [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), 'auto', task,
           '--binary', binary, '--focus', focus, '--seed', case['address'],
           '--objective', objective]
    if max_rounds is not None:
        cmd += ['--max-rounds', str(max_rounds)]
    if max_tools is not None:
        cmd += ['--max-tools', str(max_tools)]
    if escalate:
        cmd.append('--escalate')
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=timeout)
    elapsed = round(time.monotonic() - started, 1)
    run_dir = parse_run_dir(proc.stdout)
    result = {'case': case['name'], 'address': case['address'],
              'truth': case.get('truth'), 'label': case.get('label'),
              'cves': case.get('cves', []), 'objective': objective,
              'returncode': proc.returncode, 'seconds': elapsed,
              'run_dir': str(run_dir) if run_dir else None}
    if run_dir and (run_dir / 'state.json').exists():
        state = json.loads((run_dir / 'state.json').read_text(encoding='utf-8'))
        review = state.get('review') or {}
        result.update({
            'status': state.get('status'),
            'review_status': review.get('status'),
            'round': state.get('round', 0),
            'tool_calls': state.get('tool_calls', 0),
            'findings': len(review.get('findings') or []),
        })
    else:
        result['error'] = (proc.stderr or proc.stdout or '')[-1000:]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Run the full 35-CVE seeded AC15 evaluation.')
    parser.add_argument('--cases', default='data/agent-cve35-seeded.json')
    parser.add_argument('--binary')
    parser.add_argument('--objective', default='balanced')
    parser.add_argument('--timeout', type=int, default=900)
    parser.add_argument('--max-rounds', type=int)
    parser.add_argument('--max-tools', type=int)
    parser.add_argument('--escalate', action='store_true')
    parser.add_argument('--workers', type=int, default=1)
    parser.add_argument('--limit', type=int)
    parser.add_argument('--output', default='runs/agent-cve35-eval.json')
    args = parser.parse_args(argv)
    spec = json.loads((ROOT / args.cases).read_text(encoding='utf-8-sig'))
    binary = args.binary or spec.get('binary')
    if not binary:
        raise ValueError('binary is required')
    cases = spec['cases'][:args.limit] if args.limit else spec['cases']
    results = []
    def run_case(case):
        try:
            return run_one(binary, case, args.objective, args.timeout,
                           args.max_rounds, args.max_tools, args.escalate)
        except subprocess.TimeoutExpired:
            return {'case': case['name'], 'address': case['address'],
                    'truth': case.get('truth'), 'label': case.get('label'),
                    'cves': case.get('cves', []), 'objective': args.objective,
                    'error': 'timeout'}

    if args.workers > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {executor.submit(run_case, case): (i, case)
                       for i, case in enumerate(cases, 1)}
            ordered = [None] * len(cases)
            for future in concurrent.futures.as_completed(futures):
                index, case = futures[future]
                result = future.result()
                ordered[index - 1] = result
                print(f"[{index}/{len(cases)}] {case['name']} {case['address']} -> "
                      f"{result.get('status')} / {result.get('review_status')} "
                      f"tools={result.get('tool_calls')} seconds={result.get('seconds')}",
                      flush=True)
            results = ordered
    else:
        for index, case in enumerate(cases, 1):
            print(f"[{index}/{len(cases)}] {case['name']} {case['address']} ({case.get('label')}) ...",
                  flush=True)
            result = run_case(case)
            results.append(result)
            print(f"  -> {result.get('status')} / {result.get('review_status')} "
                  f"rounds={result.get('round')} tools={result.get('tool_calls')} "
                  f"seconds={result.get('seconds')}", flush=True)
    payload = {'cases': args.cases, 'binary': binary, 'objective': args.objective,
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

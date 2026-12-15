"""Run the agent's selected triage candidates and evaluate selection/support recall."""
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


def load_selected(run_dir):
    state = json.loads(Path(run_dir, 'state.json').read_text(encoding='utf-8-sig'))
    review = state.get('review') or {}
    return {
        'run_dir': str(run_dir),
        'focus': (state.get('task') or {}).get('focus') or 'cmdi',
        'selected': review.get('selected_candidates') or [],
    }


def run_one(binary, case, focus, objective, escalate, timeout):
    if focus == 'overflow':
        task = (f"只分析 seed 指定的函数 {case['name']} {case['address']}，"
                f"判断是否存在缓冲区溢出/越界写；证据不足就 insufficient；最后给一个 finding。")
    else:
        task = (f"只分析 seed 指定的函数 {case['name']} {case['address']}，"
                f"判断是否存在命令注入；证据不足就 insufficient；最后给一个 finding。")
    cmd = [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), 'auto', task,
           '--binary', binary, '--focus', focus, '--seed', case['address'],
           '--objective', objective]
    if escalate:
        cmd.append('--escalate')
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=timeout)
    elapsed = round(time.monotonic() - started, 1)
    run_dir = parse_run_dir(proc.stdout)
    result = {'case': case.get('name'), 'address': case.get('address'),
              'reason': case.get('reason', ''), 'focus': focus, 'seconds': elapsed,
              'run_dir': str(run_dir) if run_dir else None}
    if run_dir and (run_dir / 'state.json').exists():
        state = json.loads((run_dir / 'state.json').read_text(encoding='utf-8'))
        review = state.get('review') or {}
        result.update({'status': state.get('status'),
                       'review_status': review.get('status'),
                       'round': state.get('round', 0),
                       'tool_calls': state.get('tool_calls', 0),
                       'findings': len(review.get('findings') or [])})
    else:
        result['review_status'] = 'error'
        result['error'] = (proc.stderr or proc.stdout or '')[-1000:]
    return result


def summarize(results, truth_cases, negative_cases):
    truth_by_addr = {c['address'].lower(): c for c in truth_cases}
    truth_by_name = {c['name'].casefold(): c for c in truth_cases}
    negative_by_addr = {c['address'].lower(): c for c in negative_cases}
    negative_by_name = {c['name'].casefold(): c for c in negative_cases}
    for result in results:
        key = str(result.get('address') or '').lower()
        name = str(result.get('case') or '').casefold()
        result['truth'] = (key in truth_by_addr or name in truth_by_name)
        result['negative'] = (key in negative_by_addr or name in negative_by_name)
        result['supported'] = result.get('review_status') == 'supported'
    return {
        'selected': len(results),
        'selected_truth': sum(1 for r in results if r.get('truth')),
        'selected_negative': sum(1 for r in results if r.get('negative')),
        'supported': sum(1 for r in results if r.get('supported')),
        'supported_truth': sum(1 for r in results if r.get('truth') and r.get('supported')),
        'supported_negative': sum(1 for r in results
                                  if r.get('negative') and r.get('supported')),
        'avg_rounds': round(sum(r.get('round', 0) for r in results) / max(1, len(results)), 2),
        'avg_seconds': round(sum(r.get('seconds', 0) for r in results) / max(1, len(results)), 1),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Analyze triage-selected candidates with the agent.')
    parser.add_argument('--triage-run', required=True)
    parser.add_argument('--binary', default=r'D:\chatgpt\ac15-reference\squashfs-root\bin\httpd')
    parser.add_argument('--objective', default='balanced')
    parser.add_argument('--escalate', action='store_true')
    parser.add_argument('--limit', type=int)
    parser.add_argument('--timeout', type=int, default=900)
    parser.add_argument('--truth-cases', default='data/agent-cve35-seeded.json')
    parser.add_argument('--negative-cases', default='data/agent-objective-negative.json')
    parser.add_argument('--output', default='runs/agent-triage-batch.json')
    args = parser.parse_args(argv)
    selected = load_selected(args.triage_run)
    cases = selected['selected'][:args.limit] if args.limit else selected['selected']
    truth = json.loads((ROOT / args.truth_cases).read_text(encoding='utf-8-sig'))['cases']
    negatives = json.loads((ROOT / args.negative_cases).read_text(encoding='utf-8-sig'))['cases']
    results = []
    for index, case in enumerate(cases, 1):
        print(f"[{index}/{len(cases)}] {case.get('name')} {case.get('address')} ...", flush=True)
        try:
            result = run_one(args.binary, case, selected['focus'], args.objective,
                             args.escalate, args.timeout)
        except subprocess.TimeoutExpired:
            result = {'case': case.get('name'), 'address': case.get('address'),
                      'focus': selected['focus'], 'review_status': 'error',
                      'error': 'timeout'}
        results.append(result)
        print(f"  -> {result.get('status')} / {result.get('review_status')}", flush=True)
    payload = {'triage_run': args.triage_run, 'focus': selected['focus'],
               'results': results, 'summary': summarize(results, truth, negatives)}
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(payload['summary'], ensure_ascii=False, indent=2))
    print('wrote', output)


if __name__ == '__main__':
    main()

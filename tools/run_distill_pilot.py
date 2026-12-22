"""Run teacher/student trajectories for the distillation pilot from a task JSON.

Example:
  python tools/run_distill_pilot.py --config .../config.teacher.json \
      --tasks bench/distill-pilot-tasks-20261222.json --split train \
      --record bench/distill-teacher-runs-20261222.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / 'agent.py'


def run_one(task, config_path, tasks_data, record_root, extra):
    split = task.get('split', 'unknown')
    task_id = task['id']
    kind = task['kind']
    if kind == 'tool-discover':
        run_dir = ROOT / 'runs' / f"distill-{extra['label']}-{task_id}-{time.strftime('%H%M%S')}"
        cmd = [sys.executable, '-X', 'utf8', str(AGENT), '--config', str(config_path),
               'tool-discover', task['task'], '--objective', task.get('objective', 'fast'),
               '--max-rounds', str(task.get('max_rounds', 3)),
               '--max-tools', str(task.get('max_tools', 6)),
               '--tools', task['tools'], '--run-dir', str(run_dir)]
    elif kind == 'explore':
        cmd = [sys.executable, '-X', 'utf8', str(AGENT), '--config', str(config_path),
               'explore', tasks_data['binary'], '--focus', task.get('focus', 'cmdi'),
               '--mode', 'api', '--seed', task['seed'],
               '--objective', task.get('objective', 'fast'),
               '--max-rounds', str(task.get('max_rounds', 4)),
               '--max-tools', str(task.get('max_tools', 12)),
               '--tools', tasks_data['explore_tools'], '--task', task['task']]
    else:
        raise ValueError('unknown task kind: ' + kind)
    if extra.get('offline_model'):
        cmd.insert(4, '--offline')  # global flag before subcommand
    started = time.time()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=extra['timeout'])
    output = (proc.stdout or '') + (proc.stderr or '')
    run_dir = None
    for line in output.splitlines():
        match = re.match(r'Run directory:\s*(.+)', line.strip())
        if match:
            run_dir = Path(match.group(1).strip())
    run_info = {'task_id': task_id, 'split': split, 'kind': kind, 'config': str(config_path),
                'command': cmd, 'exit_code': proc.returncode, 'seconds': round(time.time() - started, 1),
                'run_dir': str(run_dir) if run_dir else None}
    if run_dir and run_dir.is_dir():
        state_file = run_dir / 'state.json'
        if state_file.is_file():
            state = json.loads(state_file.read_text(encoding='utf-8'))
            run_info.update({'status': state.get('status'), 'rounds': state.get('round'),
                             'tool_calls': state.get('tool_calls'),
                             'review_status': (state.get('review') or {}).get('status'),
                             'json_repairs': len(state.get('json_repairs') or []),
                             'model_requests': len(list(run_dir.glob('model-request-*.json'))),
                             'evidence_n': len(state.get('evidence') or [])})
    run_info['output_tail'] = output[-600:]
    return run_info


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    parser.add_argument('--tasks', required=True)
    parser.add_argument('--split', choices=('train', 'eval', 'all'), default='train')
    parser.add_argument('--task-id', action='append', default=[])
    parser.add_argument('--label', default='teacher')
    parser.add_argument('--offline-model', action='store_true',
                        help='student/local run: add --offline')
    parser.add_argument('--record', default='')
    parser.add_argument('--timeout', type=int, default=900)
    args = parser.parse_args()
    data = json.loads(Path(args.tasks).read_text(encoding='utf-8'))
    tasks = [task for task in data['tasks']
             if args.split == 'all' or task.get('split') == args.split]
    if args.task_id:
        tasks = [task for task in tasks if task['id'] in set(args.task_id)]
    record_path = Path(args.record) if args.record else (
        ROOT / 'bench' / f"distill-{args.label}-runs-{time.strftime('%Y%m%d-%H%M%S')}.json")
    existing = []
    if record_path.is_file():
        try:
            existing = json.loads(record_path.read_text(encoding='utf-8')).get('runs', [])
        except Exception:
            existing = []
    runs = list(existing)
    for task in tasks:
        print('=== running', task['id'], '...', flush=True)
        info = run_one(task, Path(args.config).resolve(), data, ROOT / 'runs',
                       {'label': args.label, 'timeout': args.timeout,
                        'offline_model': args.offline_model})
        print(json.dumps({k: info.get(k) for k in ('task_id', 'status', 'rounds', 'tool_calls',
                                                   'model_requests', 'seconds', 'run_dir')},
                         ensure_ascii=False), flush=True)
        runs.append(info)
        record_path.parent.mkdir(parents=True, exist_ok=True)
        record_path.write_text(json.dumps({'schema': 'distill-runs/1', 'config': str(args.config),
                                           'label': args.label, 'runs': runs},
                                          ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    total_requests = sum(item.get('model_requests') or 0 for item in runs)
    print(json.dumps({'record': str(record_path), 'runs': len(runs),
                      'model_requests_total': total_requests}, ensure_ascii=False))


if __name__ == '__main__':
    main()

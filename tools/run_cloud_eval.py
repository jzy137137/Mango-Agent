"""Run the fixed cloud-agent evaluation set through the unified cloud-agent entry.

Example:
  python tools/run_cloud_eval.py \
      --tasks bench/cloud-agent-eval-20261223.json \
      --config config.json --label cloud-eval-20261223

Metrics are derived from each run's state.json and run directory files:
  status / rounds / tool_calls / model_requests / json valid rate (repair proxy)
  / failed tools / gate rejections / review status / findings / recommendations
  / online search & fetch counts (cost proxy) / seconds / expectation checks.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / 'agent.py'
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _parse_first_json(text):
    """Return the cloud-route/1 object from combined cloud-agent output.

    Parent stdout/stderr buffering can interleave child workflow output ahead
    of the route JSON, so look for the schema marker rather than the first
    brace in the stream.
    """
    text = str(text or '')
    marker = '"cloud-route/1"'
    pos = text.find(marker)
    while pos >= 0:
        start = text.rfind('{', 0, pos)
        while start >= 0:
            try:
                obj, _ = json.JSONDecoder().raw_decode(text[start:])
                if isinstance(obj, dict) and obj.get('schema') == 'cloud-route/1':
                    return obj
            except ValueError:
                pass
            start = text.rfind('{', 0, start)
        pos = text.find(marker, pos + len(marker))
    # Fallback: a plain first object (useful for synthetic tests).
    start = text.find('{')
    if start >= 0:
        try:
            obj, _ = json.JSONDecoder().raw_decode(text[start:])
            return obj if isinstance(obj, dict) else None
        except ValueError:
            return None
    return None


def build_eval_command(task, config_path, run_dir=None):
    """Build the cloud-agent argv for one eval task."""
    cmd = [sys.executable, '-X', 'utf8', str(AGENT),
           '--config', str(config_path), 'cloud-agent', task['task']]
    for key, flag in (
            ('binary', '--binary'), ('rootfs', '--rootfs'), ('results', '--results'),
            ('focus', '--focus'), ('objective', '--objective'),
            ('max_rounds', '--max-rounds'), ('max_tools', '--max-tools'),
            ('candidate', '--candidate'), ('scope', '--scope'),
            ('mode', '--mode')):
        value = task.get(key)
        if value is not None:
            cmd += [flag, str(value)]
    seeds = task.get('seeds') or task.get('seed') or []
    if isinstance(seeds, str):
        seeds = [seeds]
    for seed in seeds:
        cmd += ['--seed', str(seed)]
    if task.get('allow_online'):
        cmd.append('--allow-online')
    if run_dir:
        cmd += ['--run-dir', str(run_dir)]
    extra = task.get('extra_args') or []
    if extra:
        if not isinstance(extra, list):
            raise ValueError('extra_args must be a list')
        cmd += [str(item) for item in extra]
    return cmd


def collect_metrics(run_dir, task, route):
    """Read state.json / run files and derive evaluation metrics."""
    from agent_layer import online_policy
    run_dir = Path(run_dir)
    state_path = run_dir / 'state.json'
    state = json.loads(state_path.read_text(encoding='utf-8')) if state_path.is_file() else {}
    metrics = state.get('metrics') or {}
    review = state.get('review') or {}
    evidence = state.get('evidence') or []
    trajectory = state.get('trajectory') or []
    usage = metrics.get('model_usage') or {}
    prompt_metrics = metrics.get('prompt') or {}

    responses = sorted(run_dir.glob('model-response-*.json'))
    initial_responses = [p for p in responses if 'repair' not in p.name]
    repair_responses = [p for p in responses if 'repair' in p.name]
    json_valid_rate = (round(max(0.0, (len(initial_responses) - len(repair_responses))
                                 / len(initial_responses)), 3)
                       if initial_responses else None)
    model_requests = len(list(run_dir.glob('model-request-*.json')))
    failed_tools = sum(1 for e in evidence if e.get('ok') is False)
    tools_used = []
    for e in evidence:
        name = e.get('tool')
        if name and name not in tools_used:
            tools_used.append(name)
    gate_rejections = sum(1 for t in trajectory
                          if t.get('actor') == 'gate'
                          and t.get('action') in ('rejected', 'retry_rejected'))
    online_search = 0
    online_fetch = 0
    for e in evidence:
        tool = e.get('tool')
        args = e.get('args') or {}
        if tool == 'plugin.toolsearch.search' and args.get('online'):
            online_search += 1
        elif tool == 'plugin.toolsearch.fetch':
            online_fetch += 1
    review_status = review.get('status')
    findings_n = len(review.get('findings') or [])
    recommendations_n = len(review.get('tool_recommendations') or [])
    online_cost_upper = online_policy.cost_upper_bound_cny(state)
    workflow = (route or {}).get('workflow')

    expects = task.get('expects') or {}
    checks = {}
    if expects.get('workflow') is not None:
        checks['workflow'] = workflow == expects['workflow']
    if expects.get('completed') is not None:
        checks['completed'] = (state.get('status') == 'completed') == bool(expects['completed'])
    if expects.get('allowed_review_statuses') is not None:
        checks['review_status'] = review_status in (expects.get('allowed_review_statuses') or [])
    if expects.get('min_recommendations') is not None:
        checks['recommendations'] = recommendations_n >= int(expects['min_recommendations'])
    if expects.get('min_findings') is not None:
        checks['findings'] = findings_n >= int(expects['min_findings'])
    if expects.get('tools_any'):
        wanted = set(expects['tools_any'])
        checks['tools_any'] = bool(set(tools_used) & wanted)
    if expects.get('max_online_searches') is not None:
        checks['online_search_cap'] = online_search <= int(expects['max_online_searches'])
    if expects.get('min_online_searches') is not None:
        checks['online_search_used'] = online_search >= int(expects['min_online_searches'])
    if expects.get('max_online_fetches') is not None:
        checks['online_fetch_cap'] = online_fetch <= int(expects['max_online_fetches'])
    checks_total = len(checks)
    checks_passed = sum(1 for value in checks.values() if value)
    accuracy = None
    if task.get('labels'):
        from agent_layer import tool_accuracy
        accuracy = tool_accuracy.evaluate(
            task['labels'], tools_used, evidence, status=state.get('status'),
            json_valid_rate=json_valid_rate, failed_tools=failed_tools,
            gate_rejections=gate_rejections, json_repairs=len(repair_responses),
            review_status=review_status)

    return {
        'status': state.get('status'),
        'rounds': state.get('round'),
        'tool_calls': state.get('tool_calls'),
        'model_requests': model_requests,
        'json_repairs': len(repair_responses),
        'json_valid_rate_first_pass': json_valid_rate,
        'failed_tools': failed_tools,
        'gate_rejections': gate_rejections,
        'tools_used': tools_used,
        'online_search_requests': online_search,
        'online_fetch_requests': online_fetch,
        'online_cost_upper_bound_cny': online_cost_upper,
        'usage_calls': usage.get('calls'),
        'calls_with_usage': usage.get('calls_with_usage'),
        'calls_missing_usage': usage.get('calls_missing_usage'),
        'prompt_tokens': usage.get('prompt_tokens'),
        'completion_tokens': usage.get('completion_tokens'),
        'total_tokens': usage.get('total_tokens'),
        'prompt_chars_total': prompt_metrics.get('total_chars_total'),
        'prompt_chars_max': prompt_metrics.get('max_total_chars'),
        'finish_normalizations': metrics.get('finish_normalizations',
                                             len(state.get('finish_normalizations') or [])),
        'review_status': review_status,
        'findings_n': findings_n,
        'recommendations_n': recommendations_n,
        'seconds': metrics.get('elapsed_seconds'),
        'evidence_n': len(evidence),
        'checks': checks,
        'checks_passed': checks_passed,
        'checks_total': checks_total,
        'all_checks_pass': checks_passed == checks_total if checks_total else None,
        'accuracy': accuracy,
    }


def run_one(task, config_path, label, timeout, run_dir_hint=None):
    run_dir_hint = run_dir_hint or (ROOT / 'runs' /
        f"cloud-eval-{label}-{task['id']}-{time.strftime('%H%M%S')}")
    cmd = build_eval_command(task, config_path, run_dir=run_dir_hint)
    started = time.time()
    timed_out = False
    proc = None
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=timeout)
        stdout, stderr = proc.stdout or '', proc.stderr or ''
        exit_code = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = (exc.stdout or b'').decode('utf-8', 'replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
        stderr = (exc.stderr or b'').decode('utf-8', 'replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
        exit_code = None
    seconds = round(time.time() - started, 1)
    combined = stdout + '\n' + stderr
    route = _parse_first_json(stdout)
    match = re.search(r'Run directory:\s*(.+)', combined)
    run_dir = match.group(1).strip() if match else None
    info = {
        'task_id': task['id'], 'kind': task.get('kind'), 'config': str(config_path),
        'route': route, 'command': cmd, 'exit_code': exit_code,
        'timed_out': timed_out, 'seconds_wall': seconds,
        'run_dir': run_dir, 'stdout_tail': stdout[-800:], 'stderr_tail': stderr[-800:],
    }
    if run_dir and Path(run_dir).is_dir():
        info.update(collect_metrics(run_dir, task, route))
    else:
        info.update({'status': 'timeout' if timed_out else 'not_executed',
                     'checks': {}, 'checks_passed': 0, 'checks_total': 0,
                     'all_checks_pass': False})
    return info


def summarize(runs):
    from agent_layer import tool_accuracy
    complete = [r for r in runs if r.get('status') == 'completed']
    checks_total = sum((r.get('checks_total') or 0) for r in runs)
    checks_passed = sum((r.get('checks_passed') or 0) for r in runs)
    valid_rates = [r['json_valid_rate_first_pass'] for r in runs
                   if r.get('json_valid_rate_first_pass') is not None]
    accs = [r['accuracy'] for r in runs if isinstance(r.get('accuracy'), dict)]
    return {
        'tasks': len(runs),
        'completed': len(complete),
        'checks_passed': checks_passed,
        'checks_total': checks_total,
        'all_checks_pass_tasks': sum(1 for r in runs if r.get('all_checks_pass')),
        'model_requests_total': sum(r.get('model_requests') or 0 for r in runs),
        'tool_calls_total': sum(r.get('tool_calls') or 0 for r in runs),
        'failed_tools_total': sum(r.get('failed_tools') or 0 for r in runs),
        'json_repairs_total': sum(r.get('json_repairs') or 0 for r in runs),
        'gate_rejections_total': sum(r.get('gate_rejections') or 0 for r in runs),
        'online_search_requests_total': sum(r.get('online_search_requests') or 0 for r in runs),
        'online_fetch_requests_total': sum(r.get('online_fetch_requests') or 0 for r in runs),
        'online_cost_upper_bound_cny_total': round(sum(
            r.get('online_cost_upper_bound_cny') or 0 for r in runs), 3),
        'recommendations_total': sum(r.get('recommendations_n') or 0 for r in runs),
        'findings_total': sum(r.get('findings_n') or 0 for r in runs),
        'prompt_tokens_total': sum(r.get('prompt_tokens') or 0 for r in runs),
        'completion_tokens_total': sum(r.get('completion_tokens') or 0 for r in runs),
        'total_tokens_total': sum(r.get('total_tokens') or 0 for r in runs),
        'calls_with_usage_total': sum(r.get('calls_with_usage') or 0 for r in runs),
        'calls_missing_usage_total': sum(r.get('calls_missing_usage') or 0 for r in runs),
        'prompt_chars_total': sum(r.get('prompt_chars_total') or 0 for r in runs),
        'finish_normalizations_total': sum(r.get('finish_normalizations') or 0 for r in runs),
        'json_valid_rate_mean': round(sum(valid_rates) / len(valid_rates), 3) if valid_rates else None,
        'seconds_total_wall': round(sum(r.get('seconds_wall') or 0 for r in runs), 1),
        'accuracy': tool_accuracy.summarize(accs) if accs else None,
    }


def render_markdown(record):
    lines = ['# Cloud Agent Eval', '',
             f"- date: {record['created_at']}",
             f"- label: `{record['label']}`",
             f"- tasks: `{record['tasks_file']}`",
             f"- config: `{record['config']}`",
             f"- cost proxy: model requests + online search/fetch counts (no token pricing)", '',
             '## Summary', '', '```json',
             json.dumps(record['summary'], ensure_ascii=False, indent=2), '```', '',
             '## Per task', '',
             '| task | workflow | status | rounds | tools | reqs | tokens | failed | repairs | review | findings | recs | secs | checks |',
             '|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---|']
    for r in record['runs']:
        checks = ', '.join(f"{k}={'✓' if v else '✗'}" for k, v in (r.get('checks') or {}).items()) or '-'
        lines.append('| {task} | {wf} | {status} | {rounds} | {tools} | {reqs} | {tokens} | {failed} | {repairs} | {review} | {findings} | {recs} | {secs} | {checks} |'.format(
            task=r.get('task_id'), wf=(r.get('route') or {}).get('workflow') or '-',
            status=r.get('status'), rounds=r.get('rounds'), tools=r.get('tool_calls'),
            reqs=r.get('model_requests'), tokens=r.get('total_tokens') if r.get('total_tokens') is not None else '-',
            failed=r.get('failed_tools'),
            repairs=r.get('json_repairs'), review=r.get('review_status') or '-',
            findings=r.get('findings_n') or 0, recs=r.get('recommendations_n') or 0,
            secs=r.get('seconds') if r.get('seconds') is not None else r.get('seconds_wall'),
            checks=checks))
    if record['summary'].get('accuracy'):
        lines += ['', '## Tool/protocol accuracy', '', '```json',
                  json.dumps(record['summary']['accuracy'], ensure_ascii=False, indent=2),
                  '```']
    lines += ['', '## Notes', '',
              '- `checks` are derived from each task\'s `expects` in the eval JSON; they are diagnostic, not a formal proof of correctness.',
              '- `json_valid_rate_first_pass = (initial responses - repair responses) / initial responses` is a repair-based proxy, not a tokenizer/parser re-run.',
              '- `tools_any` means at least one of the expected tools appears in the evidence ledger.']
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tasks', default=str(ROOT / 'bench' / 'cloud-agent-eval-20261223.json'))
    parser.add_argument('--config', default='')
    parser.add_argument('--task-id', action='append', default=[])
    parser.add_argument('--label', default='cloud-eval-20261223')
    parser.add_argument('--record', default='')
    parser.add_argument('--timeout', type=int, default=900)
    args = parser.parse_args()
    tasks_file = Path(args.tasks)
    data = json.loads(tasks_file.read_text(encoding='utf-8-sig'))
    tasks = data.get('tasks') or []
    if args.task_id:
        wanted = set(args.task_id)
        tasks = [t for t in tasks if t['id'] in wanted]
    config_path = Path(args.config or data.get('config') or (ROOT / 'config.json'))
    if not config_path.is_absolute():
        config_path = ROOT / config_path
    record_path = Path(args.record) if args.record else (
        ROOT / 'bench' / f'cloud-agent-eval-result-{args.label}.json')
    runs = []
    for task in tasks:
        print('=== running', task['id'], '...', flush=True)
        info = run_one(task, config_path, args.label, args.timeout)
        print(json.dumps({k: info.get(k) for k in (
            'task_id', 'status', 'rounds', 'tool_calls', 'model_requests', 'failed_tools',
            'review_status', 'seconds', 'seconds_wall', 'checks', 'run_dir')},
            ensure_ascii=False), flush=True)
        runs.append(info)
        partial = {'schema': 'cloud-agent-eval-result/1', 'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
                   'label': args.label, 'tasks_file': str(tasks_file), 'config': str(config_path),
                   'summary': summarize(runs), 'runs': runs}
        record_path.parent.mkdir(parents=True, exist_ok=True)
        record_path.write_text(json.dumps(partial, ensure_ascii=False, indent=2) + '\n',
                               encoding='utf-8')
    record = {'schema': 'cloud-agent-eval-result/1', 'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
              'label': args.label, 'tasks_file': str(tasks_file), 'config': str(config_path),
              'summary': summarize(runs), 'runs': runs}
    record_path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    md_path = record_path.with_suffix('.md')
    md_path.write_text(render_markdown(record), encoding='utf-8')
    print(json.dumps({'record': str(record_path), 'markdown': str(md_path),
                      'summary': record['summary']}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()

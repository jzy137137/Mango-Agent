"""AC15 blind (unseeded) mining evaluation.

No truth function address/name is passed to the agent. Each run receives only
the binary, a generic task and a focus/budget; the agent must discover
candidates itself (e.g. candidate_queue), pick functions, collect evidence and
emit findings. Findings are then scored against the NVD CVE truth35 function
manifest (mapped to the current rebuild binary) and the mapped negatives.

Metrics per run:
  truth_fn_found / 35              -> blind function-level recall
  cves whose function was found / 43 -> blind CVE-level recall
  unique supported addresses matching truth / all unique supported addresses
                                    -> blind precision (relative to NVD truth)
  supported findings at non-truth addresses (incl. known negatives) -> FP-like
  candidate_queue coverage of truth addresses (what the discovery stage saw)
  status, rounds, tool calls, model requests, tokens, seconds, budget overflow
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

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / 'agent.py'
RUN_DIR_RE = re.compile(r'^Run directory:\s*(.+?)\s*$', re.MULTILINE)
DEFAULT_TASK = ('对这份固件 httpd 做只读自主静态分析：请自主发现并核验命令注入或缓冲区溢出等'
                '可支持的风险候选，给出 findings；没有可靠证据就 insufficient_evidence。'
                '不要依赖 Mango 告警。')


def _hex(value):
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return None


def load_truth(truth_path, neg_path):
    truth = json.loads(Path(truth_path).read_text(encoding='utf-8'))
    neg = json.loads(Path(neg_path).read_text(encoding='utf-8'))
    by_addr = {}
    cve_to_func = {}
    for c in truth['cases']:
        a = _hex(c['address'])
        by_addr[a] = c
        for cve in c.get('cves') or []:
            cve_to_func.setdefault(cve, []).append(c['name'])
    neg_addrs = {_hex(c['address']): c for c in neg['cases']}
    return truth, by_addr, cve_to_func, neg_addrs


def build_command(task, binary, config_path, focus, objective, max_rounds, max_tools):
    cmd = [sys.executable, '-X', 'utf8', str(AGENT), '--config', str(config_path),
           'cloud-agent', task, '--binary', binary, '--focus', focus,
           '--mode', 'api']
    if objective:
        cmd += ['--objective', objective]
    if max_rounds is not None:
        cmd += ['--max-rounds', str(max_rounds)]
    if max_tools is not None:
        cmd += ['--max-tools', str(max_tools)]
    return cmd


def score_run(run_dir, *, by_addr, cve_to_func, neg_addrs, wall_seconds=None):
    run_dir = Path(run_dir) if run_dir else None
    state = json.loads((run_dir / 'state.json').read_text(encoding='utf-8')) if run_dir and (run_dir / 'state.json').is_file() else {}
    review = state.get('review') or {}
    findings = [f for f in (review.get('findings') or []) if isinstance(f, dict)]
    supported = [f for f in findings if f.get('status') == 'supported']
    sup_addrs = []
    for f in supported:
        a = _hex(f.get('address'))
        if a is not None and a not in sup_addrs:
            sup_addrs.append(a)
    truth_hits = [a for a in sup_addrs if a in by_addr]
    non_truth = [a for a in sup_addrs if a not in by_addr]
    cves_found = sorted(cve for cve, names in cve_to_func.items()
                        if any(a in by_addr and by_addr[a]['name'] in names for a in truth_hits))
    evidence = state.get('evidence') or []
    candidate_seen = set()
    cq_calls = 0
    cq_returned = 0
    for e in evidence:
        if e.get('tool') != 'candidate_queue':
            continue
        cq_calls += 1
        result = e.get('result') or {}
        if isinstance(result, dict):
            rows = result.get('candidates') or []
            if isinstance(rows, list):
                cq_returned += len(rows)
                for row in rows:
                    a = _hex(row.get('address')) if isinstance(row, dict) else None
                    if a is not None:
                        candidate_seen.add(a)
    candidate_truth_seen = sorted(a for a in candidate_seen if a in by_addr)
    metrics = state.get('metrics') or {}
    usage = metrics.get('model_usage') or {}
    prompt = metrics.get('prompt') or {}
    online = metrics.get('online') or {}
    runs = list(run_dir.glob('model-request-*.json')) if run_dir else []
    supported_titles = [{'address': f.get('address'), 'title': f.get('title'),
                         'status': f.get('status'),
                         'evidence_n': len(f.get('evidence') or [])}
                        for f in supported]
    neg_hits = sorted(a for a in non_truth if a in neg_addrs)
    return {
        'status': state.get('status'), 'review_status': review.get('status'),
        'findings_n': len(findings), 'supported_n': len(supported),
        'supported_unique_addresses': len(sup_addrs),
        'truth_fn_found': len(truth_hits),
        'truth_fn_recall': round(len(truth_hits) / 35, 4),
        'truth_cves_found': len(cves_found),
        'truth_cve_recall': round(len(cves_found) / len(cve_to_func), 4),
        'truth_hit_names': sorted(by_addr[a]['name'] for a in truth_hits),
        'truth_missed_names': sorted(c['name'] for a, c in by_addr.items() if a not in truth_hits),
        'truth_hit_cves': cves_found,
        'non_truth_supported': len(non_truth),
        'non_truth_addresses': [hex(a) for a in non_truth],
        'negative_hits': [hex(a) for a in neg_hits],
        'precision_relative_nvd': round(len(truth_hits) / len(sup_addrs), 4) if sup_addrs else None,
        'candidate_queue_calls': cq_calls,
        'candidate_queue_returned_total': cq_returned,
        'candidate_queue_unique_addresses': len(candidate_seen),
        'candidate_queue_truth_seen': len(candidate_truth_seen),
        'candidate_queue_truth_missed': len(by_addr) - len(candidate_truth_seen),
        'rounds': state.get('round'), 'tool_calls': state.get('tool_calls'),
        'model_requests': len(runs),
        'prompt_tokens': usage.get('prompt_tokens'),
        'completion_tokens': usage.get('completion_tokens'),
        'total_tokens': usage.get('total_tokens'),
        'prompt_chars': prompt.get('total_chars_total'),
        'seconds': metrics.get('elapsed_seconds'), 'seconds_wall': wall_seconds,
        'finish_normalizations': metrics.get('finish_normalizations'),
        'online_searches': online.get('online_searches'),
        'online_fetches': online.get('online_fetches'),
        'supported_titles': supported_titles,
    }


def run_one(task, binary, config_path, focus, objective, max_rounds, max_tools,
            timeout, label, index, truth_ctx):
    cmd = build_command(task, binary, config_path, focus, objective, max_rounds, max_tools)
    started = time.time()
    timed_out = False
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=timeout)
        stdout, stderr, exit_code = proc.stdout or '', proc.stderr or '', proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = (exc.stdout or '') if isinstance(exc.stdout, str) else (exc.stdout or b'').decode('utf-8', 'replace')
        stderr = (exc.stderr or '') if isinstance(exc.stderr, str) else (exc.stderr or b'').decode('utf-8', 'replace')
        exit_code = None
    wall = round(time.time() - started, 1)
    combined = stdout + '\n' + stderr
    matches = RUN_DIR_RE.findall(combined)
    run_dir = matches[-1].strip() if matches else None
    result = score_run(run_dir, by_addr=truth_ctx['by_addr'],
                       cve_to_func=truth_ctx['cve_to_func'],
                       neg_addrs=truth_ctx['neg_addrs'], wall_seconds=wall)
    result.update({'run_index': index, 'label': label, 'exit_code': exit_code,
                   'timed_out': timed_out, 'run_dir': run_dir,
                   'command': cmd})
    if not run_dir:
        result['stderr_tail'] = stderr[-800:]
        result['stdout_tail'] = stdout[-800:]
    return result


def summarize(runs, cve_to_func):
    if not runs:
        return {}
    def mean(key, digits=4):
        vals = [r[key] for r in runs if r.get(key) is not None]
        return round(sum(vals) / len(vals), digits) if vals else None
    union_truth = sorted({n for r in runs for n in (r.get('truth_hit_names') or [])})
    union_cves = sorted({c for r in runs for c in (r.get('truth_hit_cves') or [])})
    return {
        'runs': len(runs),
        'completed': sum(1 for r in runs if r.get('status') == 'completed'),
        'budget_exhausted': sum(1 for r in runs if r.get('status') == 'budget_exhausted'),
        'model_error': sum(1 for r in runs if r.get('status') == 'model_error'),
        'mean_truth_fn_recall': mean('truth_fn_recall'),
        'max_truth_fn_recall': max((r.get('truth_fn_recall') or 0 for r in runs), default=0),
        'min_truth_fn_recall': min((r.get('truth_fn_recall') or 0 for r in runs), default=0),
        'mean_truth_cve_recall': mean('truth_cve_recall'),
        'mean_precision_relative_nvd': mean('precision_relative_nvd'),
        'total_supported_findings': sum(r.get('supported_n') or 0 for r in runs),
        'total_unique_supported_addresses': sum(r.get('supported_unique_addresses') or 0 for r in runs),
        'total_truth_hits': sum(r.get('truth_fn_found') or 0 for r in runs),
        'total_non_truth_supported': sum(r.get('non_truth_supported') or 0 for r in runs),
        'total_negative_hits': sum(len(r.get('negative_hits') or []) for r in runs),
        'union_truth_found': len(union_truth), 'union_truth_recall': round(len(union_truth) / 35, 4),
        'union_cve_found': len(union_cves), 'union_cve_recall': round(len(union_cves) / len(cve_to_func), 4),
        'union_truth_names': union_truth, 'union_cve_ids': union_cves,
        'mean_rounds': mean('rounds', 2), 'mean_tool_calls': mean('tool_calls', 2),
        'total_model_requests': sum(r.get('model_requests') or 0 for r in runs),
        'total_tokens': sum(r.get('total_tokens') or 0 for r in runs),
        'total_seconds_wall': round(sum(r.get('seconds_wall') or 0 for r in runs), 1),
        'mean_candidate_queue_calls': mean('candidate_queue_calls', 2),
        'mean_candidate_truth_seen': mean('candidate_queue_truth_seen', 2),
        'max_candidate_truth_seen': max((r.get('candidate_queue_truth_seen') or 0 for r in runs), default=0),
    }


def render_markdown(record):
    s = record['summary']
    lines = ['# AC15 Blind Mining Eval (unseeded)', '',
             f"- date: {record['created_at']}",
             f"- label: `{record['label']}`",
             f"- binary: `{record['binary']}` (sha `{record.get('binary_sha256','')[:16]}...`)",
             f"- task: {record['task']}",
             f"- focus: `{record['focus']}`; objective: `{record['objective']}`; "
             f"max_rounds={record['setting'].get('max_rounds')}; max_tools={record['setting'].get('max_tools')}",
             '', '## Summary', '', '```json',
             json.dumps(s, ensure_ascii=False, indent=2), '```', '',
             '## Per-run', '',
             '| run | status | review | fn recall | CVE recall | supported | non-truth | candidate truth seen | rounds/tools | tokens | seconds |',
             '|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|']
    for r in record['runs']:
        lines.append('| {i} | {status} | {review} | {fn} | {cve} | {sup} | {nt} | {cq} | {rounds}/{tools} | {tok} | {sec} |'.format(
            i=r.get('run_index'), status=r.get('status'), review=r.get('review_status') or '-',
            fn=r.get('truth_fn_recall'), cve=r.get('truth_cve_recall'),
            sup=r.get('supported_unique_addresses'), nt=r.get('non_truth_supported'),
            cq=r.get('candidate_queue_truth_seen'), rounds=r.get('rounds'),
            tools=r.get('tool_calls'), tok=r.get('total_tokens'), sec=r.get('seconds_wall')))
    lines += ['', '## Findings per run', '']
    for r in record['runs']:
        lines.append(f"### run {r.get('run_index')} ({r.get('status')}, {r.get('review_status')})")
        lines.append('')
        if r.get('truth_hit_names'):
            lines.append(f"- truth hits: {', '.join(r['truth_hit_names'])}")
        else:
            lines.append('- truth hits: none')
        if r.get('non_truth_addresses'):
            lines.append(f"- non-truth supported: {', '.join(r['non_truth_addresses'])}")
        for t in r.get('supported_titles') or []:
            lines.append(f"  - {t.get('address')}: {str(t.get('title'))[:200]}")
        lines.append('')
    lines += ['## Notes', '',
              '- Blind = no seed function address/name/type is given to the agent; only binary + generic task + focus.',
              '- Ground truth = AC15 NVD-named functions mapped to rebuild4 addresses (35 functions / 43 CVEs); negatives = 5 mapped known non-truth functions.',
              '- precision_relative_nvd = unique supported addresses matching truth / all unique supported addresses; non-truth supported findings may include real bugs not listed in NVD truth, so treat as FP-like relative to NVD truth, not absolute.',
              '- A run only sees a bounded budget; low recall may reflect exploration budget/candidate coverage, not confirmation ability.']
    return '\n'.join(lines) + '\n'


def main():
    p = argparse.ArgumentParser(description='AC15 unseeded blind mining evaluation')
    p.add_argument('--truth', default=str(ROOT / 'bench' / 'accuracy-truth35-rebuild4-20261223.json'))
    p.add_argument('--negatives', default=str(ROOT / 'bench' / 'accuracy-negatives-rebuild4-20261223.json'))
    p.add_argument('--binary', default='')
    p.add_argument('--config', default=str(ROOT / 'config.json'))
    p.add_argument('--task', default=DEFAULT_TASK)
    p.add_argument('--focus', choices=['cmdi', 'overflow', 'general'], default='general')
    p.add_argument('--objective', default='balanced')
    p.add_argument('--max-rounds', type=int)
    p.add_argument('--max-tools', type=int)
    p.add_argument('--runs', type=int, default=3)
    p.add_argument('--workers', type=int, default=2)
    p.add_argument('--timeout', type=int, default=900)
    p.add_argument('--label', default='blind-r0')
    p.add_argument('--record', default='')
    args = p.parse_args()
    truth, by_addr, cve_to_func, neg_addrs = load_truth(args.truth, args.negatives)
    binary = args.binary or truth.get('binary')
    record_path = Path(args.record) if args.record else (ROOT / 'bench' / f'accuracy-blind-{args.label}.json')
    record = {'schema': 'accuracy-blind-eval/1',
              'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
              'label': args.label, 'binary': binary,
              'binary_sha256': truth.get('binary_sha256'),
              'truth_file': str(args.truth), 'negatives_file': str(args.negatives),
              'task': args.task, 'focus': args.focus, 'objective': args.objective,
              'setting': {'max_rounds': args.max_rounds, 'max_tools': args.max_tools,
                          'runs': args.runs, 'workers': args.workers, 'timeout': args.timeout},
              'runs': [], 'summary': {}}
    ctx = {'by_addr': by_addr, 'cve_to_func': cve_to_func, 'neg_addrs': neg_addrs}

    def job(i):
        print(f'=== blind run {i}/{args.runs} ...', flush=True)
        r = run_one(args.task, binary, args.config, args.focus, args.objective,
                    args.max_rounds, args.max_tools, args.timeout, args.label, i, ctx)
        print(json.dumps({k: r.get(k) for k in (
            'run_index', 'status', 'review_status', 'truth_fn_found', 'truth_fn_recall',
            'truth_cve_recall', 'precision_relative_nvd', 'supported_n',
            'non_truth_supported', 'candidate_queue_truth_seen', 'rounds', 'tool_calls',
            'total_tokens', 'seconds_wall', 'run_dir')}, ensure_ascii=False), flush=True)
        return r

    runs = []
    if args.workers > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futures = [ex.submit(job, i) for i in range(1, args.runs + 1)]
            for fut in concurrent.futures.as_completed(futures):
                runs.append(fut.result())
        runs.sort(key=lambda r: r.get('run_index') or 0)
    else:
        for i in range(1, args.runs + 1):
            runs.append(job(i))
    record['runs'] = runs
    record['summary'] = summarize(runs, cve_to_func)
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    md_path = record_path.with_suffix('.md')
    md_path.write_text(render_markdown(record), encoding='utf-8')
    print(json.dumps({'record': str(record_path), 'markdown': str(md_path),
                      'summary': record['summary']}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()

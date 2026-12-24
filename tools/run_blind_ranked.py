"""Blind ranked-candidate mining evaluation (entry_role = handler -> per-candidate seed).

This is the second-stage blind pipeline: candidates are discovered from
candidate_queue (no truth), ranked by the tool's own entry_role result
(handler vs handler_callee/unreachable), and then each selected candidate is
handed to cloud-agent as a per-candidate task (seed = discovered address,
focus=general). No truth address/name/type is ever given to the agent; truth
is only used by this scorer after the run.

Expected effect: all 35 truth functions are handlers among the 126 handler
candidates (unreachable/handler_callee candidates dropped); running all 126
handlers should retain 35/35 truth coverage while cutting 333 candidates to
126. A pilot with --limit N estimates cost and per-candidate support rate.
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools import prefilter_gate  # noqa: E402

AGENT = ROOT / 'agent.py'
RUN_DIR_RE = re.compile(r'^Run directory:\s*(.+?)\s*$', re.MULTILINE)
TASK_TEMPLATE = ('只分析候选函数 {name} {address}，判断是否存在命令注入或缓冲区溢出等风险；'
                 '证据不足就 insufficient_evidence；最后给一个 finding。')


def _hex(value):
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return None


def load_context(truth_path, neg_path):
    truth = json.loads(Path(truth_path).read_text(encoding='utf-8'))
    neg = json.loads(Path(neg_path).read_text(encoding='utf-8'))
    by_addr = {}
    cve_to_func = {}
    for c in truth['cases']:
        by_addr[_hex(c['address'])] = c
        for cve in c.get('cves') or []:
            cve_to_func.setdefault(cve, []).append(c['name'])
    neg_addrs = {_hex(c['address']): c for c in neg['cases']}
    return truth, by_addr, cve_to_func, neg_addrs


def select_candidates(roles_path, role='handler', limit=None, offset=0, order='address'):
    data = json.loads(Path(roles_path).read_text(encoding='utf-8'))
    rows = [c for c in data.get('candidates') or [] if c.get('role') == role]
    if order == 'sink_count':
        rows.sort(key=lambda c: (-len(c.get('sinks') or []), int(c['address'], 16)))
    else:
        rows.sort(key=lambda c: int(c['address'], 16))
    rows = rows[offset:]
    if limit is not None:
        rows = rows[:limit]
    return rows


def build_command(candidate, binary, config_path, focus, objective, max_rounds, max_tools, task_template):
    task = task_template.format(name=candidate.get('name') or '', address=candidate['address'])
    cmd = [sys.executable, '-X', 'utf8', str(AGENT), '--config', str(config_path),
           'cloud-agent', task, '--binary', binary, '--seed', candidate['address'],
           '--focus', focus, '--mode', 'api']
    if objective:
        cmd += ['--objective', objective]
    if max_rounds is not None:
        cmd += ['--max-rounds', str(max_rounds)]
    if max_tools is not None:
        cmd += ['--max-tools', str(max_tools)]
    return cmd


def score_candidate(run_dir, candidate, *, by_addr, cve_to_func, neg_addrs, wall_seconds=None):
    run_dir = Path(run_dir) if run_dir else None
    state = json.loads((run_dir / 'state.json').read_text(encoding='utf-8')) if run_dir and (run_dir / 'state.json').is_file() else {}
    review = state.get('review') or {}
    findings = [f for f in (review.get('findings') or []) if isinstance(f, dict)]
    supported = [f for f in findings if f.get('status') == 'supported']
    addr = _hex(candidate['address'])
    truth_case = by_addr.get(addr)
    is_truth = truth_case is not None
    is_negative = addr in neg_addrs
    supported_at_candidate = any(_hex(f.get('address')) == addr for f in supported)
    any_supported = bool(supported)
    metrics = state.get('metrics') or {}
    usage = metrics.get('model_usage') or {}
    runs = list(run_dir.glob('model-request-*.json')) if run_dir else []
    cves = []
    if truth_case:
        for cve, names in cve_to_func.items():
            if truth_case['name'] in names:
                cves.append(cve)
    return {
        'candidate_id': candidate.get('id') if 'id' in candidate else None,
        'name': candidate.get('name'), 'address': candidate['address'],
        'truth': is_truth, 'truth_name': truth_case['name'] if truth_case else None,
        'negative': is_negative,
        'found_supported_at_candidate': supported_at_candidate,
        'any_supported': any_supported, 'supported_n': len(supported),
        'truth_supported': is_truth and (supported_at_candidate or any_supported),
        'non_truth_supported': (not is_truth) and (supported_at_candidate or any_supported),
        'negative_hit': is_negative and (supported_at_candidate or any_supported),
        'cves': cves,
        'status': state.get('status'), 'review_status': review.get('status'),
        'rounds': state.get('round'), 'tool_calls': state.get('tool_calls'),
        'model_requests': len(runs),
        'total_tokens': usage.get('total_tokens'),
        'prompt_tokens': usage.get('prompt_tokens'),
        'completion_tokens': usage.get('completion_tokens'),
        'seconds': metrics.get('elapsed_seconds'), 'seconds_wall': wall_seconds,
        'finish_normalizations': metrics.get('finish_normalizations'),
        'run_dir': str(run_dir) if run_dir else None,
        'supported_titles': [{'address': f.get('address'), 'title': f.get('title')}
                             for f in supported],
    }


def run_one(candidate, binary, config_path, focus, objective, max_rounds, max_tools,
            timeout, label, index, task_template, ctx):
    cmd = build_command(candidate, binary, config_path, focus, objective, max_rounds,
                        max_tools, task_template)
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
    matches = RUN_DIR_RE.findall((stdout or '') + '\n' + (stderr or ''))
    run_dir = matches[-1].strip() if matches else None
    r = score_candidate(run_dir, candidate, by_addr=ctx['by_addr'],
                        cve_to_func=ctx['cve_to_func'], neg_addrs=ctx['neg_addrs'],
                        wall_seconds=wall)
    r.update({'run_index': index, 'label': label, 'exit_code': exit_code,
              'timed_out': timed_out, 'command': cmd})
    if not run_dir:
        r['stderr_tail'] = stderr[-800:]
        r['stdout_tail'] = stdout[-800:]
    return r


def summarize(runs, *, selected_n, truth_in_selected, negatives_in_selected, cve_to_func):
    tp = [r for r in runs if r.get('truth_supported')]
    fp = [r for r in runs if r.get('non_truth_supported')]
    neg_hits = [r for r in runs if r.get('negative_hit')]
    cves = sorted({c for r in tp for c in (r.get('cves') or [])})
    truth_in_processed = sum(1 for r in runs if r.get('truth'))
    truth_n = len({name for names in cve_to_func.values() for name in names})
    cve_n = len(cve_to_func)
    def mean(key):
        vals = [r[key] for r in runs if r.get(key) is not None]
        return round(sum(vals) / len(vals), 2) if vals else None
    return {
        'selected_candidates': selected_n,
        'truth_in_selected': truth_in_selected,
        'negatives_in_selected': negatives_in_selected,
        'processed': len(runs),
        'prefiltered_candidates': sum(1 for r in runs if r.get('prefiltered')),
        'api_processed': sum(1 for r in runs if not r.get('prefiltered')),
        'completed': sum(1 for r in runs if r.get('status') == 'completed'),
        'model_error': sum(1 for r in runs if r.get('status') == 'model_error'),
        'truth_supported': len(tp),
        'truth_in_processed': truth_in_processed,
        'recall_over_processed_truth': (round(len(tp) / truth_in_processed, 4)
                                        if truth_in_processed else None),
        'truth_n': truth_n, 'cve_n': cve_n,
        'recall_over_selected_truth': round(len(tp) / truth_in_selected, 4) if truth_in_selected else None,
        'recall_over_all_truth': round(len(tp) / truth_n, 4) if truth_n else None,
        'recall_over_all_truth35': round(len(tp) / 35, 4) if truth_n == 35 else None,
        'cves_supported': len(cves),
        'cve_recall_over_all': round(len(cves) / cve_n, 4) if cve_n else None,
        'cve_recall_over_43': round(len(cves) / cve_n, 4) if cve_n == 43 else None,
        'supported_candidates_total': len(tp) + len(fp),
        'non_truth_supported': len(fp),
        'precision_relative_nvd': (round(len(tp) / (len(tp) + len(fp)), 4)
                                   if (len(tp) + len(fp)) else None),
        'negative_hits': len(neg_hits),
        'negative_fpr': round(len(neg_hits) / negatives_in_selected, 4) if negatives_in_selected else None,
        'mean_rounds': mean('rounds'), 'mean_tool_calls': mean('tool_calls'),
        'total_model_requests': sum(r.get('model_requests') or 0 for r in runs),
        'total_tokens': sum(r.get('total_tokens') or 0 for r in runs),
        'total_seconds_wall': round(sum(r.get('seconds_wall') or 0 for r in runs), 1),
        'truth_supported_names': sorted(r.get('truth_name') for r in tp),
        'truth_missed_names': [],
        'non_truth_supported_cases': [{'name': r.get('name'), 'address': r.get('address'),
                                        'titles': r.get('supported_titles')} for r in fp],
        'negative_hit_cases': [r.get('name') for r in neg_hits],
    }


def prefiltered_candidate_result(candidate, gate, index, label, ctx):
    addr = _hex(candidate['address'])
    truth_case = ctx['by_addr'].get(addr)
    is_truth = truth_case is not None
    is_negative = addr in ctx['neg_addrs']
    # truth/negative flags are scoring-only; local gate never sees them.
    return {
        'run_index': index, 'name': candidate.get('name'), 'address': candidate['address'],
        'truth': is_truth, 'truth_name': truth_case['name'] if truth_case else None,
        'negative': is_negative,
        'found_supported_at_candidate': False, 'any_supported': False,
        'supported_n': 0, 'truth_supported': False, 'non_truth_supported': False,
        'negative_hit': False, 'cves': [], 'status': 'prefiltered',
        'review_status': 'insufficient_evidence', 'rounds': 0, 'tool_calls': 0,
        'model_requests': 0, 'total_tokens': 0, 'prompt_tokens': 0,
        'completion_tokens': 0, 'seconds': 0, 'seconds_wall': 0,
        'finish_normalizations': 0, 'run_dir': None, 'supported_titles': [],
        'prefiltered': True, 'prefilter_reason': gate.get('reason'),
        'prefilter_chain_count': gate.get('chain_count'), 'prefilter_role': gate.get('role'),
        'label': label,
    }


def render_markdown(record):
    s = record['summary']
    lines = ['# AC15 Blind Ranked-Candidate Mining Eval', '',
             f"- date: {record['created_at']}",
             f"- label: `{record['label']}`",
             f"- binary: `{record['binary']}` (sha `{record.get('binary_sha256','')[:16]}...`)",
             f"- selection: role=`{record['role']}`, offset={record['offset']}, limit={record['limit']}",
             f"- per-candidate: focus=`{record['focus']}`, objective=`{record['objective']}`, "
             f"max_rounds={record['setting'].get('max_rounds')}, max_tools={record['setting'].get('max_tools')}",
             '', '## Summary', '', '```json',
             json.dumps(s, ensure_ascii=False, indent=2), '```', '',
             '## Per candidate', '',
             '| name | address | truth | neg | supported | status | review | rounds/tools | tokens | seconds |',
             '|---|---|---|---|---|---|---|---|---:|---:|']
    for r in record['runs']:
        lines.append('| {name} | {addr} | {truth} | {neg} | {sup} | {status} | {review} | {rounds}/{tools} | {tok} | {sec} |'.format(
            name=r.get('name'), addr=r.get('address'), truth='Y' if r.get('truth') else '',
            neg='Y' if r.get('negative') else '',
            sup=('✓' if r.get('truth_supported') else ('FP' if r.get('non_truth_supported') else '') ),
            status=r.get('status'), review=r.get('review_status') or '-',
            rounds=r.get('rounds'), tools=r.get('tool_calls'),
            tok=r.get('total_tokens'), sec=r.get('seconds_wall')))
    lines += ['', '## Notes', '',
              '- Blind: candidates are discovered from candidate_queue and filtered by the tool\'s own entry_role=handler; no truth is passed to the agent.',
              '- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.',
              '- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.',
              '- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.']
    return '\n'.join(lines) + '\n'


def main():
    p = argparse.ArgumentParser(description='Blind ranked-candidate (handler) mining evaluation')
    p.add_argument('--candidates', default=str(ROOT / 'bench' / 'accuracy-blind-candidate-roles-20261223.json'))
    p.add_argument('--truth', default=str(ROOT / 'bench' / 'accuracy-truth35-rebuild4-20261223.json'))
    p.add_argument('--negatives', default=str(ROOT / 'bench' / 'accuracy-negatives-rebuild4-20261223.json'))
    p.add_argument('--binary', default='')
    p.add_argument('--config', default=str(ROOT / 'config.json'))
    p.add_argument('--role', default='handler')
    p.add_argument('--offset', type=int, default=0)
    p.add_argument('--limit', type=int)
    p.add_argument('--order', choices=['address', 'sink_count'], default='address',
                   help='candidate order; sink_count processes multi-sink handlers first')
    p.add_argument('--focus', choices=['cmdi', 'overflow', 'general'], default='general')
    p.add_argument('--objective', default='fast')
    p.add_argument('--max-rounds', type=int)
    p.add_argument('--max-tools', type=int)
    p.add_argument('--workers', type=int, default=3)
    p.add_argument('--timeout', type=int, default=600)
    p.add_argument('--task-template', default=TASK_TEMPLATE)
    p.add_argument('--label', default='blind-ranked-pilot')
    p.add_argument('--record', default='')
    p.add_argument('--strict-prefilter', action='store_true',
                   help='run extract_chains/entry_role locally first; skip the LLM for candidates '
                        'that can never pass the strict supported guard (no chain / not handler).')
    args = p.parse_args()
    truth, by_addr, cve_to_func, neg_addrs = load_context(args.truth, args.negatives)
    binary = args.binary or truth.get('binary')
    candidates = select_candidates(args.candidates, args.role, args.limit, args.offset,
                                   order=args.order)
    selected_truth = sum(1 for c in candidates if _hex(c['address']) in by_addr)
    selected_neg = sum(1 for c in candidates if _hex(c['address']) in neg_addrs)
    record_path = Path(args.record) if args.record else (ROOT / 'bench' / f'accuracy-blind-ranked-{args.label}.json')
    record = {'schema': 'accuracy-blind-ranked/1',
              'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
              'label': args.label, 'binary': binary,
              'binary_sha256': truth.get('binary_sha256'),
              'strict_prefilter': bool(args.strict_prefilter),
              'truth_file': str(args.truth), 'negatives_file': str(args.negatives),
              'candidates_file': str(args.candidates), 'role': args.role,
              'offset': args.offset, 'limit': args.limit,
              'focus': args.focus, 'objective': args.objective,
              'setting': {'max_rounds': args.max_rounds, 'max_tools': args.max_tools,
                          'workers': args.workers, 'timeout': args.timeout},
              'runs': [], 'summary': {}}
    ctx = {'by_addr': by_addr, 'cve_to_func': cve_to_func, 'neg_addrs': neg_addrs}
    prefilter_backend = None
    if args.strict_prefilter:
        import agent
        try:
            prefilter_backend = agent.create_ida(agent.read_json(args.config))
            print('strict prefilter enabled; backend=', type(prefilter_backend).__name__, flush=True)
        except Exception as exc:  # noqa: BLE001
            print('strict prefilter unavailable (fail open):', type(exc).__name__, str(exc)[:200], flush=True)

    def job(pair):
        i, c = pair
        print(f'=== ranked candidate {i}/{len(candidates)}: {c.get("name")} {c["address"]} ...', flush=True)
        if prefilter_backend is not None:
            gate = prefilter_gate.evaluate(
                prefilter_backend, name=c.get('name') or '', address=c['address'],
                expected_sha256=truth.get('binary_sha256'),
                allow_config_cmdi=bool(agent.read_json(args.config).get('allow_config_cmdi')))
            if gate.get('skip'):
                r = prefiltered_candidate_result(c, gate, i, args.label, ctx)
                print(json.dumps({k: r.get(k) for k in ('run_index', 'name', 'status',
                                                        'prefilter_reason', 'prefilter_chain_count',
                                                        'prefilter_role')}, ensure_ascii=False), flush=True)
                return r
        r = run_one(c, binary, args.config, args.focus, args.objective, args.max_rounds,
                    args.max_tools, args.timeout, args.label, i, args.task_template, ctx)
        print(json.dumps({k: r.get(k) for k in (
            'run_index', 'name', 'address', 'truth', 'negative', 'truth_supported',
            'non_truth_supported', 'status', 'review_status', 'rounds', 'tool_calls',
            'total_tokens', 'seconds_wall', 'run_dir')}, ensure_ascii=False), flush=True)
        return r

    runs = []
    pairs = list(enumerate(candidates, 1))
    def _partial():
        ordered = sorted(runs, key=lambda r: r.get('run_index') or 0)
        rec = dict(record)
        rec['runs'] = ordered
        rec['summary'] = summarize(ordered, selected_n=len(candidates),
                                   truth_in_selected=selected_truth,
                                   negatives_in_selected=selected_neg,
                                   cve_to_func=cve_to_func)
        rec['partial'] = True
        record_path.parent.mkdir(parents=True, exist_ok=True)
        record_path.write_text(json.dumps(rec, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if args.workers > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            for fut in concurrent.futures.as_completed([ex.submit(job, p) for p in pairs]):
                runs.append(fut.result())
                _partial()
        runs.sort(key=lambda r: r.get('run_index') or 0)
    else:
        for pair in pairs:
            runs.append(job(pair))
            _partial()
    record['runs'] = runs
    record.pop('partial', None)
    record['summary'] = summarize(runs, selected_n=len(candidates),
                                  truth_in_selected=selected_truth,
                                  negatives_in_selected=selected_neg,
                                  cve_to_func=cve_to_func)
    # missed truth names are computed against selected candidates
    missed = [c['name'] for c in candidates if _hex(c['address']) in by_addr
              and not any(r.get('truth_supported') and _hex(r.get('address')) == _hex(c['address']) for r in runs)]
    record['summary']['truth_missed_names'] = sorted(missed)
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    md_path = record_path.with_suffix('.md')
    md_path.write_text(render_markdown(record), encoding='utf-8')
    print(json.dumps({'record': str(record_path), 'markdown': str(md_path),
                      'summary': record['summary']}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()

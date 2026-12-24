"""Run the AC15 truth35 + negative finding-accuracy evaluation.

Truth cases come from a mapped manifest (truth function names -> current IDA
binary addresses) and negatives from known non-truth functions. Each case runs the
cloud agent through the unified ``cloud-agent`` router (or legacy ``auto`` when
``--entry auto`` / ``--escalate`` needs the auto escalation flag).

Metrics:
  truth: supported at the truth address (TP), recall, support-any diagnostics
  negatives: supported finding/review -> false positive, FPR
  combined truth+negative precision / recall / F1 (sample-level caveat!)
  evidence citation verifiability for supported findings
  usage / tokens / prompt chars / seconds / rounds / tools / finish normalizations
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


def _hex(value):
    try:
        return int(str(value), 16)
    except (TypeError, ValueError):
        return None


def _build_task(case):
    focus = case.get('focus') or 'cmdi'
    if focus == 'cmdi':
        return (f"只分析 seed 指定的函数 {case['name']} {case['address']}，"
                f"判断是否存在命令注入；证据不足就 insufficient；最后给一个 finding。")
    return (f"只分析 seed 指定的函数 {case['name']} {case['address']}，"
            f"判断是否存在缓冲区溢出/越界写；证据不足就 insufficient；最后给一个 finding。")


def build_command(case, binary, config_path, *, entry='cloud-agent', objective='balanced',
                  max_rounds=None, max_tools=None, escalate=False, timeout=600):
    task = _build_task(case)
    focus = case.get('focus') or 'cmdi'
    cmd = [sys.executable, '-X', 'utf8', str(AGENT), '--config', str(config_path)]
    if entry == 'auto' or escalate:
        cmd += ['auto', task, '--binary', binary, '--focus', focus,
                '--seed', case['address'], '--objective', objective]
        if max_rounds is not None:
            cmd += ['--max-rounds', str(max_rounds)]
        if max_tools is not None:
            cmd += ['--max-tools', str(max_tools)]
        if escalate:
            cmd.append('--escalate')
    else:
        cmd += ['cloud-agent', task, '--binary', binary, '--focus', focus,
                '--seed', case['address'], '--objective', objective,
                '--mode', 'api']
        if max_rounds is not None:
            cmd += ['--max-rounds', str(max_rounds)]
        if max_tools is not None:
            cmd += ['--max-tools', str(max_tools)]
    return cmd


def _evidence_citations(finding, state):
    evidence = {e.get('id'): e for e in (state.get('evidence') or []) if e.get('id')}
    citations = finding.get('evidence') or []
    ok = True
    non_hint = True
    for item in citations:
        eid = item.get('id') if isinstance(item, dict) else None
        e = evidence.get(eid)
        if not e or not e.get('ok'):
            ok = False
            continue
        result = e.get('result')
        if isinstance(result, dict) and result.get('hint_only'):
            non_hint = False
        if e.get('evidence_class') in ('hint', 'external_hint'):
            non_hint = False
    return bool(citations) and ok, bool(citations) and ok and non_hint


def score_case(case, run_dir, wall_seconds=None):
    run_dir = Path(run_dir) if run_dir else None
    state = {}
    if run_dir and (run_dir / 'state.json').is_file():
        state = json.loads((run_dir / 'state.json').read_text(encoding='utf-8'))
    review = state.get('review') or {}
    findings = review.get('findings') or []
    supported = [f for f in findings if isinstance(f, dict) and f.get('status') == 'supported']
    truth = case.get('label') != 'negative'
    target = _hex(case.get('address'))
    matched = [f for f in supported if _hex(f.get('address')) == target]
    citations_ok = True
    citations_non_hint = True
    if supported:
        citation_flags = [_evidence_citations(f, state) for f in supported]
        citations_ok = all(flag[0] for flag in citation_flags)
        citations_non_hint = all(flag[1] for flag in citation_flags)
    metrics = state.get('metrics') or {}
    usage = (metrics.get('model_usage') or {})
    prompt = (metrics.get('prompt') or {})
    online = (metrics.get('online') or {})
    model_requests = len(list(run_dir.glob('model-request-*.json'))) if run_dir else 0
    out = {
        'case': case['name'], 'truth': case.get('truth'), 'address': case.get('address'),
        'label': case.get('label'), 'focus': case.get('focus'),
        'status': state.get('status'), 'review_status': review.get('status'),
        'findings_n': len(findings), 'supported_n': len(supported),
        'supported_at_truth': bool(matched) if truth else None,
        'supported_any': bool(supported) if truth else None,
        'false_positive': (bool(supported) or review.get('status') == 'supported') if not truth else None,
        'citations_ok': citations_ok if supported else None,
        'citations_non_hint': citations_non_hint if supported else None,
        'rounds': state.get('round'), 'tool_calls': state.get('tool_calls'),
        'model_requests': model_requests,
        'seconds': metrics.get('elapsed_seconds'), 'seconds_wall': wall_seconds,
        'prompt_tokens': usage.get('prompt_tokens'),
        'completion_tokens': usage.get('completion_tokens'),
        'total_tokens': usage.get('total_tokens'),
        'prompt_chars': prompt.get('total_chars_total'),
        'online_searches': online.get('online_searches'),
        'online_fetches': online.get('online_fetches'),
        'finish_normalizations': metrics.get('finish_normalizations'),
        'run_dir': str(run_dir) if run_dir else None,
        'finding_titles': [f.get('title') for f in supported],
        'finding_addresses': [f.get('address') for f in supported],
    }
    return out


def run_one(case, binary, config_path, *, entry, objective, max_rounds, max_tools,
            escalate, timeout, label):
    cmd = build_command(case, binary, config_path, entry=entry, objective=objective,
                        max_rounds=max_rounds, max_tools=max_tools, escalate=escalate,
                        timeout=timeout)
    started = time.time()
    timed_out = False
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=timeout)
        stdout, stderr, exit_code = proc.stdout or '', proc.stderr or '', proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = (exc.stdout or b'') if isinstance(exc.stdout, str) else (exc.stdout or b'').decode('utf-8', 'replace')
        stderr = (exc.stderr or b'') if isinstance(exc.stderr, str) else (exc.stderr or b'').decode('utf-8', 'replace')
        exit_code = None
    wall = round(time.time() - started, 1)
    combined = stdout + '\n' + stderr
    matches = RUN_DIR_RE.findall(combined)
    run_dir = matches[-1].strip() if matches else None
    result = score_case(case, run_dir, wall_seconds=wall)
    result.update({'label_run': label, 'exit_code': exit_code, 'timed_out': timed_out})
    if not run_dir:
        result['stderr_tail'] = stderr[-800:]
        result['stdout_tail'] = stdout[-800:]
    return result


def prefiltered_result(case, gate, label):
    """A zero-API result for a case that cannot pass the strict supported guard."""
    truth = case.get('label') != 'negative'
    return {
        'case': case['name'], 'truth': case.get('truth'), 'address': case.get('address'),
        'label': case.get('label'), 'focus': case.get('focus'),
        'status': 'prefiltered', 'review_status': 'insufficient_evidence',
        'findings_n': 0, 'supported_n': 0,
        'supported_at_truth': False if truth else None,
        'supported_any': False if truth else None,
        'false_positive': False if not truth else None,
        'citations_ok': None, 'citations_non_hint': None,
        'rounds': 0, 'tool_calls': 0, 'model_requests': 0,
        'seconds': 0, 'seconds_wall': 0,
        'prompt_tokens': 0, 'completion_tokens': 0, 'total_tokens': 0,
        'prompt_chars': 0, 'online_searches': 0, 'online_fetches': 0,
        'finish_normalizations': 0, 'run_dir': None,
        'finding_titles': [], 'finding_addresses': [],
        'prefiltered': True, 'prefilter_reason': gate.get('reason'),
        'prefilter_chain_count': gate.get('chain_count'),
        'prefilter_role': gate.get('role'),
        'label_run': label, 'exit_code': None, 'timed_out': False,
    }


def summarize(results):
    truth = [r for r in results if r.get('label') != 'negative']
    neg = [r for r in results if r.get('label') == 'negative']
    tp = sum(1 for r in truth if r.get('supported_at_truth'))
    fn = len(truth) - tp
    fp = sum(1 for r in neg if r.get('false_positive'))
    tn = len(neg) - fp
    supported_all = [r for r in results if (r.get('supported_n') or 0) > 0 or r.get('review_status') == 'supported']
    verified = [r for r in supported_all if r.get('citations_ok') and r.get('citations_non_hint')]
    usage = lambda key: sum(r.get(key) or 0 for r in results)
    precision = round(tp / (tp + fp), 4) if (tp + fp) else None
    recall = round(tp / len(truth), 4) if truth else None
    f1 = (round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else None)
    return {
        'truth_n': len(truth), 'tp': tp, 'fn': fn,
        'recall': recall,
        'negatives_n': len(neg), 'fp': fp, 'tn': tn,
        'false_positive_rate': round(fp / len(neg), 4) if neg else None,
        'precision': precision,
        'f1': f1,
        'supported_cases': len(supported_all),
        'evidence_verified_n': len(verified),
        'evidence_verified_rate': round(len(verified) / len(supported_all), 4) if supported_all else None,
        'completed': sum(1 for r in results if r.get('status') == 'completed'),
        'errors': sum(1 for r in results if r.get('status') not in ('completed', 'budget_exhausted',
                                                                   'model_error', 'prefiltered')
                                                                    and r.get('status') is not None),
        'prefiltered_cases': sum(1 for r in results if r.get('prefiltered')),
        'api_cases': sum(1 for r in results if not r.get('prefiltered')),
        'model_requests_total': usage('model_requests'),
        'prompt_tokens_total': usage('prompt_tokens'),
        'completion_tokens_total': usage('completion_tokens'),
        'total_tokens_total': usage('total_tokens'),
        'seconds_total_wall': round(sum(r.get('seconds_wall') or 0 for r in results), 1),
        'tool_calls_total': usage('tool_calls'),
    }


def render_markdown(record):
    s = record['summary']
    lines = ['# Finding Accuracy Eval', '',
             f"- date: {record['created_at']}", f"- label: `{record['label']}`",
             f"- binary: `{record['binary']}` (sha256 `{record.get('binary_sha256','')[:16]}...`)",
             f"- entry: `{record['entry']}`; objective: `{record['objective']}`; escalate: {record['escalate']}",
             '', '## Summary', '', '```json', json.dumps(s, ensure_ascii=False, indent=2), '```', '',
             '## Per case', '',
             '| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |',
             '|---|---|---|---|---|---:|---|---:|---:|---|']
    for r in record['runs']:
        lines.append('| {case} | {label} | {status} | {review} | {hit} | {fp} | {rounds}/{tools} | {secs} | {tok} | {run} |'.format(
            case=r.get('case'), label=r.get('label'), status=r.get('status'),
            review=r.get('review_status') or '-',
            hit=('✓' if r.get('supported_at_truth') else '✗') if r.get('label') != 'negative' else '-',
            fp=('✓' if r.get('false_positive') else '✗') if r.get('label') == 'negative' else '-',
            rounds=r.get('rounds'), tools=r.get('tool_calls'), secs=r.get('seconds_wall'),
            tok=r.get('total_tokens') if r.get('total_tokens') is not None else '-',
            run=(Path(r['run_dir']).name if r.get('run_dir') else '-')))
    lines += ['', '## Caveats', '',
              '- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;',
              '  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).',
              '- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,',
              '  so precision is indicative, not a full-binary false-positive rate.',
              '- supported_at_truth requires a supported finding whose address equals the truth case address;',
              '  a supported finding at another address is visible via `supported_n` and finding_addresses.']
    return '\n'.join(lines) + '\n'


def main():
    p = argparse.ArgumentParser(description='AC15 truth35 + negative finding accuracy evaluator')
    p.add_argument('--truth', default=str(ROOT / 'bench' / 'accuracy-truth35-rebuild4-20261223.json'))
    p.add_argument('--negatives', default=str(ROOT / 'bench' / 'accuracy-negatives-rebuild4-20261223.json'))
    p.add_argument('--config', default=str(ROOT / 'config.json'))
    p.add_argument('--binary', default='')
    p.add_argument('--entry', choices=['cloud-agent', 'auto'], default='cloud-agent')
    p.add_argument('--objective', default='balanced')
    p.add_argument('--max-rounds', type=int)
    p.add_argument('--max-tools', type=int)
    p.add_argument('--escalate', action='store_true')
    p.add_argument('--limit-truth', type=int)
    p.add_argument('--limit-negatives', type=int)
    p.add_argument('--only-case', action='append', default=[],
                   help='only run these case names (repeatable; useful for retrying misses)')
    p.add_argument('--workers', type=int, default=2)
    p.add_argument('--timeout', type=int, default=600)
    p.add_argument('--label', default='accuracy-r0')
    p.add_argument('--record', default='')
    p.add_argument('--strict-prefilter', action='store_true',
                   help='run extract_chains/entry_role locally first; skip the LLM when the strict '
                        'supported guard can never pass (no chain / not handler). No API cost.')
    args = p.parse_args()
    truth = json.loads(Path(args.truth).read_text(encoding='utf-8-sig'))
    neg = json.loads(Path(args.negatives).read_text(encoding='utf-8-sig'))
    binary = args.binary or truth.get('binary')
    tcases = truth.get('cases') or []
    ncases = neg.get('cases') or []
    if args.limit_truth is not None:
        tcases = tcases[:args.limit_truth]
    if args.limit_negatives is not None:
        ncases = ncases[:args.limit_negatives]
    cases = tcases + ncases
    if args.only_case:
        wanted = set(args.only_case)
        cases = [c for c in cases if c['name'] in wanted]
    record_path = Path(args.record) if args.record else (
        ROOT / 'bench' / f'accuracy-finding-{args.label}.json')
    record = {'schema': 'accuracy-finding-eval/1',
              'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
              'label': args.label, 'entry': args.entry, 'objective': args.objective,
              'escalate': bool(args.escalate), 'binary': binary,
              'strict_prefilter': bool(args.strict_prefilter),
              'binary_sha256': truth.get('binary_sha256'),
              'truth_file': str(args.truth), 'negatives_file': str(args.negatives),
              'cases_file_note': truth.get('note'),
              'setting': {'max_rounds': args.max_rounds, 'max_tools': args.max_tools,
                          'workers': args.workers, 'timeout': args.timeout},
              'runs': [], 'summary': {}}
    prefilter_backend = None
    if args.strict_prefilter:
        import agent
        try:
            prefilter_backend = agent.create_ida(agent.read_json(args.config))
            print('strict prefilter enabled; backend=', type(prefilter_backend).__name__, flush=True)
        except Exception as exc:  # noqa: BLE001
            print('strict prefilter unavailable (fail open):', type(exc).__name__, str(exc)[:200], flush=True)

    def run_case(case):
        print('=== running', case['name'], case['address'], case.get('label'), '...', flush=True)
        if prefilter_backend is not None:
            gate = prefilter_gate.evaluate(
                prefilter_backend, name=case['name'], address=case['address'],
                expected_sha256=truth.get('binary_sha256'),
                allow_config_cmdi=bool(agent.read_json(args.config).get('allow_config_cmdi')))
            if gate.get('skip'):
                r = prefiltered_result(case, gate, args.label)
                print(json.dumps({k: r.get(k) for k in ('case', 'status', 'prefilter_reason',
                                                        'prefilter_chain_count', 'prefilter_role')},
                                 ensure_ascii=False), flush=True)
                return r
        r = run_one(case, binary, args.config, entry=args.entry, objective=args.objective,
                    max_rounds=args.max_rounds, max_tools=args.max_tools,
                    escalate=args.escalate, timeout=args.timeout, label=args.label)
        print(json.dumps({k: r.get(k) for k in ('case', 'status', 'review_status',
                                                 'supported_at_truth', 'false_positive',
                                                 'rounds', 'tool_calls', 'seconds_wall',
                                                 'total_tokens', 'run_dir')},
                         ensure_ascii=False), flush=True)
        return r

    runs = []
    if args.workers > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futures = [ex.submit(run_case, c) for c in cases]
            for fut in concurrent.futures.as_completed(futures):
                runs.append(fut.result())
        order = {c['name']: i for i, c in enumerate(cases)}
        runs.sort(key=lambda r: order.get(r.get('case'), 999))
    else:
        for c in cases:
            runs.append(run_case(c))
    record['runs'] = runs
    record['summary'] = summarize(runs)
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    md_path = record_path.with_suffix('.md')
    md_path.write_text(render_markdown(record), encoding='utf-8')
    print(json.dumps({'record': str(record_path), 'markdown': str(md_path),
                      'summary': record['summary']}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    main()

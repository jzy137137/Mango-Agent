"""Repeat dynamic_crash chains against a fresh service to check reproducibility.

This is deliberately a *second-stage* check: ``dynamic_runner`` finds a crash in
the first pass.  Here we isolate one crash chain, put only that chain in the
candidate's dynamic_queue, and start a fresh service for every repeat.  It does
not claim root-cause information: it records signal/control evidence and whether
the crash reproduces.
"""
from __future__ import annotations

import copy
import json
import shutil
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 'mango-crash-confirm/1'
OUTCOME_LABELS = (
    'reproducible_crash', 'intermittent_crash', 'unreproducible',
    'unverified', 'inconclusive',
)
DEFAULTS = {
    'binary': None, 'rootfs': None, 'arch': None, 'host': None, 'port': None,
    'bootstrap_path': None, 'cmd': None, 'check': None,
    'max_payloads': None, 'timeout': None, 'one_shot': None,
    'retry_on_error': None, 'allow_stale': None, 'pre_requests': None,
}


def _attempt_summary(result):
    """Keep only the fields needed to audit a single confirmation attempt."""
    verdicts = dict(result.get('verdicts') or {})
    crash_rows = []
    for chain in result.get('results') or []:
        for row in chain.get('rows') or []:
            data = row.get('result') or {}
            if data.get('status') == 'crash':
                req = row.get('req') or {}
                crash_rows.append({
                    'signal': data.get('signal'),
                    'length': len(req.get('value') or ''),
                })
    return {
        'verdicts': verdicts,
        'counts': dict(result.get('counts') or {}),
        'control': (result.get('control') or {}).get('status')
                   if isinstance(result.get('control'), dict) else result.get('control'),
        'env_broken': bool(result.get('env_broken')),
        'crash_rows': crash_rows,
    }


def classify_attempts(attempts, repeats):
    """Return a stable outcome for a chain from its repeat attempts."""
    if repeats < 1 or len(attempts) != repeats:
        raise ValueError('repeats 必须 >= 1，且 attempts 数要等于 repeats')
    if any(a.get('error') for a in attempts):
        return 'inconclusive'
    if any(a.get('env_broken') or a.get('control') != 'no-crash' for a in attempts):
        return 'inconclusive'
    crashes = sum(1 for a in attempts
                  if (a.get('verdicts') or {}).get('dynamic_crash', 0) > 0)
    if crashes == repeats:
        return 'reproducible_crash'
    if crashes:
        return 'intermittent_crash'
    if any((a.get('verdicts') or {}).get('dynamic_unverified', 0) > 0
           for a in attempts):
        return 'unverified'
    return 'unreproducible'


def _markdown(summary):
    lines = ['# 崩溃链重复确认', '',
             f'- 输入：`{summary["study"]}`',
             f'- 每条链重复：{summary["repeats"]} 次',
             '- 判定要求：每次对照组均为 no-crash；崩溃指同一参数再次触发 SIGSEGV/其他信号。', '',
             '| 链 | 函数 | 参数 → sink | 重复 | 复现次数 | 结果 |',
             '|---:|---|---|---:|---:|---|']
    for item in summary.get('chains') or []:
        lines.append('| {chain} | {fn} | {param} → {sink} | {n} | {cr} | {outcome} |'.format(
            chain=item.get('chain_index'), fn=item.get('function'),
            param=item.get('source_param'), sink=item.get('sink'),
            n=item.get('repeats'), cr=item.get('crash_attempts'),
            outcome=item.get('outcome')))
    lines += ['', '说明：这只是稳定复现的进程崩溃（DoS 类）判断，不提供崩溃栈/根因，'
                  '也不等同于命令执行确认。']
    return '\n'.join(lines) + '\n'


def merge_into_dynamic(folder, summary):
    """Fold crash repeat outcomes into the dynamic result as final stability.

    The original first-pass ``verdicts`` are kept untouched.  Each dynamic
    crash result gets a ``crash_stability`` record and, after a complete
    confirmation pass, ``verdicts_after_crash_confirm`` replaces the
    unconfirmed ``dynamic_crash`` bucket by the concrete repeat outcome.
    """
    folder = Path(folder)
    dynamic_path = folder / 'dynamic.json'
    if not dynamic_path.is_file():
        raise ValueError(f'{folder} 缺少 dynamic.json')
    dynamic = json.loads(dynamic_path.read_text(encoding='utf-8'))
    by_chain = {item.get('chain_index'): item for item in summary.get('chains') or []}
    for item in dynamic.get('results') or []:
        confirmed = by_chain.get(item.get('chain_index'))
        if confirmed is None:
            continue
        item['crash_stability'] = {
            'outcome': confirmed.get('outcome'),
            'repeats': confirmed.get('repeats'),
            'crash_attempts': confirmed.get('crash_attempts'),
        }
    dynamic['crash_confirmation'] = {
        'schema': summary.get('schema'),
        'repeats': summary.get('repeats'),
        'only': summary.get('only') or '',
        'complete': not bool(summary.get('only')),
        'counts': dict(summary.get('counts') or {}),
        'chains': [
            {'chain_index': item.get('chain_index'),
             'function': item.get('function'),
             'outcome': item.get('outcome'),
             'repeats': item.get('repeats'),
             'crash_attempts': item.get('crash_attempts')}
            for item in summary.get('chains') or []
        ],
    }
    if not summary.get('only'):
        after = Counter()
        for item in dynamic.get('results') or []:
            verdict = item.get('verdict')
            if verdict == 'dynamic_crash':
                outcome = (item.get('crash_stability') or {}).get('outcome')
                after[outcome or 'unverified'] += 1
            elif verdict:
                after[verdict] += 1
        dynamic['verdicts_after_crash_confirm'] = dict(after)
    dynamic_path.write_text(json.dumps(dynamic, ensure_ascii=False, indent=2) + '\n',
                            encoding='utf-8')
    return dynamic


def confirm_folder(folder, *, repeats=3, only=None, config=None,
                   runner=None, **overrides):
    """Re-run each dynamic_crash chain in isolation.

    ``folder`` must be a Study directory that already has ``dynamic.json`` from
    a dynamic_runner pass.  The static queue is copied to per-repeat temp dirs
    under ``<folder>/crash-confirm/``; the original report is not rewritten.
    Returns and writes ``crash_confirm.json`` and ``crash_confirm.md``.
    """
    folder = Path(folder)
    if repeats < 1:
        raise ValueError('repeats 必须 >= 1')
    report_path = folder / 'report.json'
    dynamic_path = folder / 'dynamic.json'
    if not report_path.is_file():
        raise ValueError(f'{folder} 不是 Study 运行目录（缺少 report.json）')
    if not dynamic_path.is_file():
        raise ValueError('缺少 dynamic.json；先运行 agent.py dyn，再做 crash-confirm')
    report = json.loads(report_path.read_text(encoding='utf-8'))
    dynamic = json.loads(dynamic_path.read_text(encoding='utf-8'))
    crashed = [item for item in dynamic.get('results') or []
               if item.get('verdict') == 'dynamic_crash'
               and (not only or only.lower() in str(item.get('function') or '').lower())]
    if not crashed:
        raise ValueError('没有可确认的 dynamic_crash 链（先跑 dyn，或用 --only 过滤）')

    measurements = dynamic.get('measurements') or {}
    options = {}
    for key in DEFAULTS:
        value = overrides.get(key)
        if value is None:
            value = measurements.get(key)
        if value is not None:
            options[key] = value
    # Auth is never read from the report: it is not stored in measurements.
    if overrides.get('auth') is not None:
        options['auth'] = overrides['auth']

    if runner is None:
        from mango.dynamic import dynamic_runner as _dynamic_runner
        runner = _dynamic_runner.run_for_folder

    output_dir = folder / 'crash-confirm'
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True)

    chains = []
    for original in crashed:
        chain_index = original.get('chain_index')
        queue = [entry for entry in (report.get('dynamic_queue') or [])
                 if entry.get('chain_index') == chain_index]
        if len(queue) != 1:
            raise ValueError(f'chain {chain_index} 在原 dynamic_queue 中不是恰好一条')
        attempts = []
        for rep in range(1, repeats + 1):
            work = output_dir / f'chain-{chain_index}-repeat-{rep}'
            work.mkdir()
            narrow = copy.deepcopy(report)
            narrow['dynamic_queue'] = queue
            narrow.pop('dynamic', None)
            narrow.pop('dynamic_validation', None)
            (work / 'report.json').write_text(
                json.dumps(narrow, ensure_ascii=False, indent=2), encoding='utf-8')
            try:
                result = runner(work, config or {}, **options)
                one = _attempt_summary(result)
                one['repeat'] = rep
                one['work_dir'] = str(work)
                attempts.append(one)
            except Exception as exc:  # noqa: BLE001 - record failed attempt and keep going
                attempts.append({'repeat': rep, 'error': repr(exc), 'work_dir': str(work)})
        tries = [a for a in attempts if not a.get('error')]
        crash_attempts = sum(1 for a in tries
                             if (a.get('verdicts') or {}).get('dynamic_crash', 0) > 0)
        item = {
            'chain_index': chain_index,
            'function': original.get('function') or report.get('function'),
            'address': original.get('address') or report.get('address'),
            'source_param': original.get('source_param'),
            'sink': original.get('sink'),
            'sink_category': original.get('sink_category'),
            'original_verdict': original.get('verdict'),
            'repeats': repeats,
            'crash_attempts': crash_attempts,
            'outcome': classify_attempts(attempts, repeats),
            'attempts': attempts,
        }
        chains.append(item)

    counts = {label: 0 for label in OUTCOME_LABELS}
    for item in chains:
        counts[item['outcome']] = counts.get(item['outcome'], 0) + 1
    summary = {
        'schema': SCHEMA,
        'study': str(folder),
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'repeats': repeats,
        'only': only or '',
        'chains': chains,
        'counts': counts,
        'note': ('重复触发 SIGSEGV 只说明已复现进程崩溃（DoS 类）；'
                 'crashes 不等于已确认可利用的命令执行，也未给出根因栈。'),
    }
    json_path = folder / 'crash_confirm.json'
    md_path = folder / 'crash_confirm.md'
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                         encoding='utf-8')
    md_path.write_text(_markdown(summary), encoding='utf-8')
    merge_into_dynamic(folder, summary)
    return summary

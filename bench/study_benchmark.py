"""Fixed-entry Study benchmark for mango-sync.

Ported from the fusion-agent benchmark so the current mango-sync rule line is
measured directly (no fusion config, no old mango-agent checkout).

Default is rule-only (no model). `perfect_upper_bound` measures whether the
rules still have a structural block; it is not model accuracy.
"""
import argparse
import csv
import json
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import fact_rules  # noqa: E402


def perfect_upper_bound(report):
    gaps = report.get('flow', {}).get('breakpoints', [])
    counts = Counter()
    for chain in report.get('flow', {}).get('chains', []):
        c = dict(chain)
        c['source'] = dict(chain.get('source', {}), kind='external_input_candidate')
        facts = {key: {'value': 'yes', 'citations': []} for key in fact_rules.fields_for(c)}
        facts['guard_effective'] = {'value': 'no', 'citations': []}
        counts[fact_rules.grade(c, facts, gaps)['status']] += 1
    return dict(counts)


def measure(folder):
    path = Path(folder) / 'report.json'
    if not path.is_file():
        return {'analysis_status': 'no_report'}
    report = json.loads(path.read_text(encoding='utf-8-sig'))
    flow = report.get('flow', {})
    chains = flow.get('chains', [])
    return {
        'analysis_status': report.get('analysis_status'),
        'chains': len(chains),
        'functions': len(flow.get('functions', [])),
        'gaps': len(flow.get('breakpoints', [])),
        'sources': dict(Counter(c.get('source', {}).get('kind') for c in chains)),
        'sinks': dict(Counter(c.get('sink', {}).get('api') for c in chains)),
        'upper_bound': perfect_upper_bound(report) if chains else {},
    }


def _run_entry(folder, binary, entry, args):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), 'study',
               str(binary), '--address', entry['address'],
               '--depth', str(args.depth), '--max-tools', str(args.max_tools),
               '--max-questions', str(args.max_questions), '--run-dir', str(folder)]
    if args.model:
        command.append('--model')
    try:
        proc = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=args.timeout)
    except subprocess.TimeoutExpired:
        return {'folder': str(folder), 'record': {'status': 'timed_out', 'error': 'timeout'}}
    tail = ((proc.stderr or '') + '\n' + (proc.stdout or '')).strip()[-800:]
    if proc.returncode != 0:
        return {'folder': str(folder), 'record': {'status': 'failed', 'error': tail}}
    state_path = folder / 'state.json'
    status = 'completed'
    if state_path.is_file():
        try:
            status = json.loads(state_path.read_text(encoding='utf-8')).get('status') or status
        except Exception:
            pass
    return {'folder': str(folder), 'record': {'status': status, 'error': None}}


def render(summary):
    lines = ['# Study 基准运行', '',
             f"- 目标：`{summary['binary']}`",
             f"- 预算：max_tools={summary['max_tools']} depth={summary['depth']} model={summary['model']}",
             f"- 时间：{summary['started_at']}", '',
             '| 入口 | 函数 | 执行 | 链 | 来源 | sink | 完美事实上界 |',
             '|---|---|---|---|---|---|---|']
    for row in summary['entries']:
        upper = row.get('upper_bound', {})
        upper_text = ', '.join(f'{k}={v}' for k, v in sorted(upper.items())) or '—'
        sources = ', '.join(f'{k}={v}' for k, v in sorted(row.get('sources', {}).items())) or '—'
        sinks = ', '.join(f'{k}={v}' for k, v in sorted(row.get('sinks', {}).items())) or '—'
        lines.append(f"| `{row['address']}` | {row.get('name', '')} | {row.get('record', '')} | "
                     f"{row.get('chains', 0)} | {sources} | {sinks} | {upper_text} |")
    lines += ['', '> 完美事实上界不是真实准确率，只表示规则层是否还存在结构性阻断。', '']
    return '\n'.join(lines)


def score(summary_path, labels_path):
    rows = json.loads(Path(summary_path).read_text(encoding='utf-8'))['entries']
    labels = {}
    if Path(labels_path).is_file():
        with Path(labels_path).open(encoding='utf-8-sig', newline='') as stream:
            for row in csv.DictReader(stream):
                labels[row.get('address', '').strip().lower()] = (row.get('expected') or '').strip().lower()
    tp = fp = fn = tn = 0
    for row in rows:
        expected = labels.get(row['address'].lower(), '')
        detected = row.get('upper_bound', {}).get('supported', 0) > 0
        if expected == 'vuln':
            tp += detected
            fn += not detected
        elif expected == 'safe':
            fp += detected
            tn += not detected
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {'labeled': tp + fn + fp + tn, 'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
            'precision': precision, 'recall': recall,
            'note': 'upper-bound scoring; use --model for real predictions'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--entries', default=str(ROOT / 'bench' / 'entries-ac15-full.json'))
    parser.add_argument('--binary', required=True)
    parser.add_argument('--out')
    parser.add_argument('--max-tools', type=int, default=64)
    parser.add_argument('--depth', type=int, default=2)
    parser.add_argument('--max-questions', type=int, default=2)
    parser.add_argument('--model', action='store_true')
    parser.add_argument('--timeout', type=int, default=300, help='Per-entry timeout in seconds')
    parser.add_argument('--retries', type=int, default=1)
    parser.add_argument('--score', action='store_true')
    args = parser.parse_args()
    entries = json.loads(Path(args.entries).read_text(encoding='utf-8-sig'))
    out = Path(args.out) if args.out else ROOT / 'runs' / 'study-bench' / datetime.now().strftime('%Y%m%d-%H%M%S')
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for entry in entries:
        print(f"[{entry.get('id')}] {entry['address']} {entry.get('name', '')}", flush=True)
        row = None
        for attempt in range(max(0, args.retries) + 1):
            folder = out / 'runs' / f"{entry.get('id', 'entry')}-a{attempt}"
            result = _run_entry(folder, args.binary, entry, args)
            row = measure(result['folder'])
            row.update(id=entry.get('id'), address=entry['address'], name=entry.get('name', ''),
                       record=result['record']['status'], error=result['record'].get('error'),
                       attempt=attempt + 1)
            if row.get('record') != 'failed':
                break
            print(f"  retry {attempt + 1}: {row.get('error')}", flush=True)
        rows.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
    summary = {'binary': str(Path(args.binary).resolve()), 'max_tools': args.max_tools,
               'depth': args.depth, 'model': args.model,
               'started_at': datetime.now().isoformat(timespec='seconds'), 'entries': rows}
    (out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    (out / 'summary.md').write_text(render(summary), encoding='utf-8')
    print('SUMMARY=' + str(out / 'summary.md'))
    if args.score:
        print(json.dumps(score(out / 'summary.json', ROOT / 'bench' / 'labels.csv'),
                         ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

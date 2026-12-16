"""Summarize a truth-labeled study benchmark with function-level rule decisions."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def summarize(out_dir, truth_path):
    out = Path(out_dir)
    summary = json.loads((out / 'summary.json').read_text(encoding='utf-8'))
    truth = json.loads(Path(truth_path).read_text(encoding='utf-8'))
    cases = truth.get('cases', truth) if isinstance(truth, dict) else truth
    truth_by_address = {str(item['address']).lower(): item for item in cases}
    rows = []
    decisions = Counter()
    for entry in summary.get('entries', []):
        address = str(entry['address']).lower()
        case = truth_by_address.get(address)
        row = {
            'id': entry.get('id'), 'address': entry['address'], 'name': entry.get('name'),
            'record': entry.get('record'), 'truth': case.get('truth') if case else None,
            'label': case.get('label') if case else None, 'cves': case.get('cves') if case else [],
            'upper_bound': entry.get('upper_bound') or {},
        }
        attempt = entry.get('attempt', 1)
        run_dir = out / 'runs' / f"{entry.get('id', 'entry')}-a{attempt - 1}"
        if not (run_dir / 'keep.json').is_file():
            run_dir = out / 'runs' / f"{entry.get('id', 'entry')}-a{attempt}"
        keep_path = run_dir / 'keep.json'
        if keep_path.is_file():
            try:
                keep = json.loads(keep_path.read_text(encoding='utf-8'))
                row.update(decision=keep.get('decision'), keep_count=keep.get('keep_count'),
                           review_count=keep.get('review_count'),
                           demoted_count=keep.get('demoted_count'),
                           unresolved_count=keep.get('unresolved_count'))
                decisions[str(keep.get('decision'))] += 1
            except ValueError:
                pass
        rows.append(row)
    truth_rows = [row for row in rows if row['truth']]
    return {
        'binary': summary.get('binary'),
        'max_tools': summary.get('max_tools'), 'depth': summary.get('depth'),
        'model': summary.get('model'),
        'entries': len(rows),
        'decisions': dict(sorted(decisions.items())),
        'truth_entries': len(truth_rows),
        'truth_keep': sum(1 for row in truth_rows if row.get('decision') == 'keep'),
        'truth_review': sum(1 for row in truth_rows if row.get('decision') == 'review'),
        'truth_demoted': sum(1 for row in truth_rows if row.get('decision') == 'demoted'),
        'truth_unresolved': sum(1 for row in truth_rows if row.get('decision') == 'unresolved'),
        'rows': rows,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', required=True, help='benchmark output directory')
    parser.add_argument('--truth', default='data/agent-cve35-seeded.json')
    parser.add_argument('--report', help='write JSON summary here')
    args = parser.parse_args()
    result = summarize(args.out, args.truth)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(text, encoding='utf-8')
    print(text)


if __name__ == '__main__':
    main()

"""Merge handler-ranked blind partial + pending runs into a full 126-handler result."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import run_blind_ranked as rr  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--partial', required=True,
                   help='merged partial record (valid_runs + pending_candidates)')
    p.add_argument('--new', default='', help='new run record (e.g. pending 45)')
    p.add_argument('--roles', default=str(ROOT / 'bench' / 'accuracy-blind-candidate-roles-20261223.json'))
    p.add_argument('--truth', default=str(ROOT / 'bench' / 'accuracy-truth35-rebuild4-20261223.json'))
    p.add_argument('--negatives', default=str(ROOT / 'bench' / 'accuracy-negatives-rebuild4-20261223.json'))
    p.add_argument('--out-json', required=True)
    p.add_argument('--out-md', default='')
    args = p.parse_args()
    truth, by_addr, cve_to_func, neg_addrs = rr.load_context(args.truth, args.negatives)
    roles = json.loads(Path(args.roles).read_text(encoding='utf-8'))
    handlers = [c for c in roles.get('candidates') or [] if c.get('role') == 'handler']
    handlers.sort(key=lambda c: int(c['address'], 16))
    order = {int(c['address'], 16): i for i, c in enumerate(handlers, 1)}
    partial = json.loads(Path(args.partial).read_text(encoding='utf-8'))
    valid = {int(r['address'], 16): r for r in partial.get('valid_runs') or []
             if r.get('status') != 'model_error'}
    if args.new:
        new = json.loads(Path(args.new).read_text(encoding='utf-8'))
        for r in new.get('runs') or []:
            if r.get('status') == 'model_error':
                continue
            valid[int(r['address'], 16)] = r
    runs = list(valid.values())
    for r in runs:
        r['run_index'] = order.get(int(r['address'], 16), r.get('run_index'))
    runs.sort(key=lambda r: r.get('run_index') or 0)
    summary = rr.summarize(runs, selected_n=len(handlers),
                           truth_in_selected=sum(1 for c in handlers if int(c['address'], 16) in by_addr),
                           negatives_in_selected=sum(1 for c in handlers if int(c['address'], 16) in neg_addrs),
                           cve_to_func=cve_to_func)
    summary['truth_missed_names'] = sorted(by_addr[int(r['address'], 16)]['name'] for r in runs
                                            if r.get('truth') and not r.get('truth_supported'))
    tp = sum(1 for r in runs if r.get('truth'))
    ts = sum(1 for r in runs if r.get('truth_supported'))
    summary['truth_in_processed'] = tp
    summary['recall_over_processed_truth'] = round(ts / tp, 4) if tp else None
    neg_in = sum(1 for r in runs if r.get('negative'))
    neg_hit = sum(1 for r in runs if r.get('negative_hit'))
    summary['negatives_in_processed'] = neg_in
    summary['negative_fpr'] = round(neg_hit / neg_in, 4) if neg_in else None
    summary['pending_candidates'] = len(handlers) - len(runs)
    pending = [{'name': c['name'], 'address': c['address'], 'truth': int(c['address'], 16) in by_addr}
               for c in handlers if int(c['address'], 16) not in valid]
    summary['pending_truth'] = sum(1 for c in pending if c['truth'])
    pt = sum(r.get('prompt_tokens') or 0 for r in runs)
    ct = sum(r.get('completion_tokens') or 0 for r in runs)
    out = {
        'schema': 'accuracy-blind-ranked/1', 'date': '2026-12-23',
        'binary': partial.get('binary'), 'binary_sha256': partial.get('binary_sha256'),
        'note': 'Handler-ranked blind pipeline full/partial result; selected 126 handlers from candidate_queue+entry_role (35/35 truth). valid runs only; model_error/pending listed separately.',
        'role': 'handler', 'focus': 'general', 'objective': 'fast',
        'selection': partial.get('selection'),
        'runs': runs, 'pending_candidates': pending,
        'summary': summary,
        'usage': {'prompt_tokens': pt, 'completion_tokens': ct, 'total_tokens': pt + ct},
        'cost_estimate': {'tokens_valid': pt + ct,
                          'peak_no_cache_upper_cny': round(pt * 2 / 1e6 + ct * 8 / 1e6, 2),
                          'offpeak_no_cache_cny': round(pt * 1 / 1e6 + ct * 4 / 1e6, 2)},
        'setting': {'objective': 'fast', 'focus': 'general', 'workers': 3},
    }
    Path(args.out_json).write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    md = rr.render_markdown({
        'created_at': out.get('date'), 'label': Path(args.out_json).stem,
        'binary': out['binary'], 'binary_sha256': out['binary_sha256'],
        'role': 'handler', 'offset': 0, 'limit': len(handlers),
        'focus': 'general', 'objective': 'fast', 'runs': runs, 'summary': summary,
        'setting': out['setting'],
    })
    Path(args.out_md or Path(args.out_json).with_suffix('.md')).write_text(md, encoding='utf-8')
    print(json.dumps({'out_json': args.out_json, 'valid': len(runs), 'pending': len(pending),
                      'summary': {k: summary.get(k) for k in (
                          'selected_candidates', 'truth_in_selected', 'processed',
                          'truth_supported', 'truth_in_processed', 'recall_over_processed_truth',
                          'recall_over_all_truth35', 'cves_supported', 'cve_recall_over_43',
                          'non_truth_supported', 'precision_relative_nvd', 'negative_hits',
                          'pending_candidates', 'pending_truth', 'total_tokens')}},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

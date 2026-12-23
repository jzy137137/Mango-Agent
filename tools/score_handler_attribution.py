"""Score handler_callee truth by attributing it to its parent handler (offline).

The strict guard currently accepts only handler findings.  Some NVD truths name
a helper (handler_callee) like AC20 `set_qosMib_list` whose parent handler is
`formSetQosBand`.  This script reports BOTH:
  - function-level: supported finding address == truth address (primary);
  - handler-attributed: a supported parent handler counts for its callee truth.
No truth is used by the mining loop; this is only an after-the-fact evaluation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--record', required=True)
    ap.add_argument('--truth', required=True)
    ap.add_argument('--mapping', required=True,
                    help='JSON mapping callee name -> {parent_name,parent_address,evidence}')
    ap.add_argument('--out', required=True)
    args = ap.parse_args()
    rec = json.loads(Path(args.record).read_text(encoding='utf-8'))
    truth = json.loads(Path(args.truth).read_text(encoding='utf-8'))['cases']
    mapping = json.loads(Path(args.mapping).read_text(encoding='utf-8'))['mapping']
    runs = rec.get('runs') or []
    sup_runs = [r for r in runs if r.get('truth_supported') or r.get('non_truth_supported')]
    sup_addrs = {r['address'] for r in sup_runs}
    truth_addrs = {t['address'] for t in truth}
    # function-level
    fn_tp = sorted(r['name'] for r in sup_runs if r['address'] in truth_addrs)
    fn_fp = sorted(r['name'] for r in sup_runs if r['address'] not in truth_addrs)
    # handler-level: map callee truth to parent handler (explicit mapping only)
    attributed_cases = []
    attributed_addrs = set()
    for t in truth:
        if t['address'] in sup_addrs:
            attributed_cases.append({'truth': t['name'], 'via': 'self', 'supported': True})
            attributed_addrs.add(t['address'])
            continue
        m = mapping.get(t['name'])
        if m and m.get('parent_address') in sup_addrs:
            attributed_cases.append({'truth': t['name'], 'via': 'parent_handler',
                                     'parent': m.get('parent_name'),
                                     'parent_address': m.get('parent_address'),
                                     'supported': True})
            attributed_addrs.add(m['parent_address'])
        elif m:
            attributed_cases.append({'truth': t['name'], 'via': 'parent_handler',
                                     'parent': m.get('parent_name'),
                                     'parent_address': m.get('parent_address'),
                                     'supported': False})
    # precision: a supported run counts as TP if its address is a truth address
    # or the parent address of a truth case that was attributed to it.
    tp_attr = sorted(r['name'] for r in sup_runs
                     if r['address'] in truth_addrs or r['address'] in attributed_addrs)
    fp_attr = sorted(r['name'] for r in sup_runs
                     if not (r['address'] in truth_addrs or r['address'] in attributed_addrs))
    n = len(truth)
    fn_recall = len(fn_tp) / n if n else None
    fn_precision = len(fn_tp) / len(sup_runs) if sup_runs else None
    attr_recall = sum(1 for x in attributed_cases if x.get('supported')) / n if n else None
    attr_precision = len(tp_attr) / (len(tp_attr) + len(fp_attr)) if (tp_attr or fp_attr) else None
    out = {'schema': 'handler-attribution-score/1',
           'record': str(Path(args.record).resolve()), 'truth': str(Path(args.truth).resolve()),
           'function_level': {'truth_n': n, 'supported_total': len(sup_runs),
                              'tp': len(fn_tp), 'fp': len(fn_fp),
                              'recall': fn_recall, 'precision': fn_precision,
                              'tp_names': fn_tp, 'fp_names': fn_fp},
           'handler_attributed': {'truth_n': n, 'supported_total': len(sup_runs),
                                  'tp_cases': sum(1 for x in attributed_cases if x.get('supported')),
                                  'tp_supported': len(tp_attr), 'fp': len(fp_attr),
                                  'recall': attr_recall, 'precision': attr_precision,
                                  'tp_names': tp_attr, 'fp_names': fp_attr,
                                  'attributed_cases': attributed_cases},
           'mapping_used': mapping}
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'function_level': out['function_level'], 'handler_attributed': {
        k: out['handler_attributed'][k] for k in ('tp_cases', 'recall', 'precision', 'tp_names', 'fp_names')}},
        ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

"""Reproducible post-gate for the online unbounded chain>=2 loop (2026-12-30).

Accept a raw supported finding only when EITHER the legacy agent rule_gate
(case_brief.rule_gate) OR the main static_rules rule_gate says "keep".
This is truth-free: both rule engines are deterministic static evidence.
"""
from __future__ import annotations
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'tools'))
import agent
import local_nudged_loop_probe as P

PARENTS = {'formSetQosBand', 'formSetVirtualSer', 'fromSetIpMacBind', 'formSetMacFilterCfg'}


def main():
    src = ROOT / 'bench/ac20-local-nudged-loop-probe-online-unbounded-chain2-demoted-r2-all30-20261230.json'
    rec = json.loads(src.read_text(encoding='utf-8'))
    base = json.loads((ROOT / 'bench/accuracy-blind-ranked-ac20-brief-full-static20261227.json').read_text(encoding='utf-8'))
    by = {r['name']: r for r in base['runs'] if not r.get('prefiltered')}
    cfg = json.loads((ROOT / 'config.ghidra.ac20.json').read_text(encoding='utf-8-sig'))
    ida = agent.create_ida(cfg)
    rows = []
    for p in rec['rows']:
        r = by[p['name']]
        s = json.loads((Path(r['run_dir']) / 'state.json').read_text(encoding='utf-8'))
        ev = next((e for e in s.get('evidence', []) if e.get('tool') == 'case_brief'), {})
        brief = (ev.get('result') or {}).get('brief') or {}
        old_rule = (brief.get('rule_gate') or {}).get('decision')
        card = P.compact_evidence(ida, p['name'], r['address'], brief)
        new_rule = (card.get('rule_gate') or {}).get('decision')
        accepted = p.get('status') == 'supported' and (old_rule == 'keep' or new_rule == 'keep')
        row = {'name': p['name'], 'truth': bool(p['truth']), 'raw_status': p.get('status'),
               'old_rule': old_rule, 'new_rule': new_rule, 'accepted': accepted,
               'final_status': 'supported' if accepted else ('review' if p.get('status') == 'supported' else p.get('status')),
               'confidence': p.get('confidence'), 'tokens': sum(int((u or {}).get('total_tokens') or 0) for u in p.get('usages', [])),
               'errors': p.get('errors') or []}
        rows.append(row)
    accepted = [x for x in rows if x['accepted']]
    tp = sum(x['truth'] for x in accepted); fp = sum(not x['truth'] for x in accepted)
    ps = [x for x in accepted if x['name'] in PARENTS]
    fpp = [x for x in accepted if not x['truth'] and x['name'] not in PARENTS]
    handler_tp = tp + len(ps); handler_fp = len(fpp)
    summary = {
        'n': len(rows), 'raw_supported': sum(x['raw_status'] == 'supported' for x in rows),
        'accepted': len(accepted), 'truth_supported': tp, 'non_truth_supported': fp,
        'precision': round(tp / (tp + fp), 4) if tp + fp else None,
        'recall': round(tp / 19, 4), 'handler_tp': handler_tp, 'handler_fp': handler_fp,
        'handler_precision': round(handler_tp / (handler_tp + handler_fp), 4) if handler_tp + handler_fp else None,
        'handler_recall': round(handler_tp / 19, 4),
        'non_truth_names': [x['name'] for x in accepted if not x['truth']],
        'tokens': sum(x['tokens'] for x in rows), 'tool_calls': sum(len(r.get('tool_calls') or []) for r in rec['rows']),
        'finished': sum(r.get('status') != 'no_finish' for r in rec['rows']), 'errors': sum(bool(r.get('errors')) for r in rec['rows']),
        'gate': 'accepted = raw supported AND (legacy rule_gate keep OR main static_rules rule_gate keep)',
    }
    out = ROOT / 'bench/ac20-online-unbounded-chain2-demoted-r2-gated-20261230.json'
    out.write_text(json.dumps({'schema': 'online-loop-rule-union-gate/1', 'summary': summary, 'rows': rows}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

"""Offline D evaluation: rule_gate/function_keep on AC20 handler candidates.

No API calls.  Uses the same agent extract_chains chains and prefilter as the
blind runs, then applies the deterministic rule/keep layer.  Reports keep /
review / demoted counts, truth/negatives and how many API cases a rule gate
could skip.
"""
from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
import function_keep  # noqa: E402
from tools import prefilter_gate  # noqa: E402


def main():
    cfg = json.loads((ROOT / 'config.ghidra.ac20.json').read_text(encoding='utf-8-sig'))
    ida = agent.create_ida(cfg)
    roles = json.loads((ROOT / 'bench/accuracy-blind-candidate-roles-ac20-ghidra-handlers-20261223.json').read_text(encoding='utf-8'))['candidates']
    truth = json.loads((ROOT / 'bench/ac20-truth19-20261223.json').read_text(encoding='utf-8'))['cases']
    neg = json.loads((ROOT / 'bench/ac20-negatives10-20261223.json').read_text(encoding='utf-8'))['cases']
    truth_names = {c['name'] for c in truth}
    neg_names = {c['name'] for c in neg}
    handlers = [c for c in roles
                if (c['role'].get('role') if isinstance(c.get('role'), dict) else c.get('role')) == 'handler']
    rows = []
    for c in handlers:
        name = c.get('name') or ''
        addr = c['address']
        chains = ida.execute('extract_chains', {'address': addr}).get('chains') or []
        gate = prefilter_gate.evaluate(ida, name=name, address=addr, allow_config_cmdi=False)
        eligible = not gate.get('skip')
        decision = 'no_chain'
        reason = ''
        fk = None
        if chains:
            try:
                fk = function_keep.build(chains, [], name, addr, context={'entry_role': 'handler'})
                decision = fk.get('decision')
                reason = fk.get('filter_reason') or ''
            except Exception as exc:  # noqa: BLE001
                decision = 'error'
                reason = type(exc).__name__ + ':' + str(exc)[:160]
        rows.append({
            'name': name, 'address': addr, 'truth': name in truth_names,
            'negative': name in neg_names, 'eligible': eligible,
            'chain_count': len(chains), 'decision': decision, 'reason': reason,
            'confirmed': (fk or {}).get('confirmed'),
            'keep_count': (fk or {}).get('keep_count'),
            'review_count': (fk or {}).get('review_count'),
            'demoted_count': (fk or {}).get('demoted_count'),
        })
    api = [r for r in rows if r['eligible']]
    api_keep = [r for r in api if r['decision'] == 'keep']
    api_demoted = [r for r in api if r['decision'] == 'demoted']
    api_review = [r for r in api if r['decision'] == 'review']
    api_unresolved = [r for r in api if r['decision'] == 'unresolved']
    def stats(subset):
        tp = sum(r['truth'] for r in subset)
        fp = sum((not r['truth'] and not r['negative']) for r in subset)
        neg = sum(r['negative'] for r in subset)
        return {'n': len(subset), 'truth': tp, 'non_truth': fp, 'negatives': neg,
                'precision': round(tp / (tp + fp), 4) if (tp + fp) else None,
                'recall_over_truth19': round(tp / 19, 4)}
    summary = {
        'handlers': len(handlers), 'api_eligible': len(api), 'prefiltered': len(handlers) - len(api),
        'api_decisions': dict(collections.Counter(r['decision'] for r in api)),
        'keep_stats': stats(api_keep), 'review_stats': stats(api_review),
        'demoted_stats': stats(api_demoted), 'unresolved_stats': stats(api_unresolved),
        'keep_truth_names': [r['name'] for r in api_keep if r['truth']],
        'keep_non_truth_names': [r['name'] for r in api_keep if not r['truth'] and not r['negative']],
        'demoted_truth_names': [r['name'] for r in api_demoted if r['truth']],
        'demoted_non_truth_names': [r['name'] for r in api_demoted if not r['truth'] and not r['negative']],
        'all_handler_decisions': dict(collections.Counter(r['decision'] for r in rows)),
        'all_truth_keep': [r['name'] for r in rows if r['truth'] and r['decision'] == 'keep'],
        'all_truth_demoted': [r['name'] for r in rows if r['truth'] and r['decision'] == 'demoted'],
        'all_truth_no_chain': [r['name'] for r in rows if r['truth'] and r['decision'] == 'no_chain'],
        'scenario_auto_keep': {
            'accepted': len(api_keep), 'online_cases': len(api) - len(api_keep),
            'truth_recall_over_19': round(sum(r['truth'] for r in api_keep) / 19, 4),
            'precision': round(sum(r['truth'] for r in api_keep) / len(api_keep), 4) if api_keep else None,
        },
        'scenario_skip_demoted': {
            'online_cases': len(api_keep) + len(api_review) + len(api_unresolved),
            'skipped': len(api_demoted),
            'truth_lost': [r['name'] for r in api_demoted if r['truth']],
            'online_truth': sum(r['truth'] for r in api_keep + api_review + api_unresolved),
        },
    }
    out = {'schema': 'ac20-rule-gate-eval/1', 'summary': summary, 'rows': rows}
    (ROOT / 'bench/ac20-rule-gate-eval-20261227.json').write_text(
        json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

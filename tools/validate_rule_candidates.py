"""Validate rule-line decisions for candidates collected by a batch run.

Reads a batch directory (candidate list from `agent.py batch --collect-only`),
keeps candidates whose entry role is reachable, extracts statement chains and
classifies each candidate with the existing function/chain rules.

This is a validation harness only; it does not add firmware-specific rules.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agent
import entry_chain
import function_judge
import function_keep
import statement_taint


def _cases(payload):
    if isinstance(payload, dict):
        return payload.get('cases') or []
    return payload or []


def summarize_truth(rows, truth_cases, negative_cases=None):
    """Attach truth/negative-label summaries to a rule validation result."""
    by_address = {str(row.get('address') or '').lower(): row for row in rows}
    by_name = {str(row.get('function') or '').casefold(): row for row in rows}
    decisions = {}
    misses = []
    for case in truth_cases or []:
        row = (by_address.get(str(case.get('address') or '').lower())
               or by_name.get(str(case.get('name') or '').casefold()))
        decision = row.get('decision') if row else 'not_in_rows'
        decisions[decision] = decisions.get(decision, 0) + 1
        if decision != 'keep':
            misses.append({'name': case.get('name'), 'address': case.get('address'),
                           'decision': decision})
    total = len(truth_cases or [])
    kept = decisions.get('keep', 0)
    negatives = []
    for case in negative_cases or []:
        if case.get('label') not in (None, 'negative'):
            continue
        row = (by_address.get(str(case.get('address') or '').lower())
               or by_name.get(str(case.get('name') or '').casefold()))
        negatives.append({'name': case.get('name'),
                          'address': case.get('address'),
                          'decision': row.get('decision') if row else 'not_in_rows'})
    return {
        'truth': {
            'total': total,
            'decisions': dict(sorted(decisions.items())),
            'keep': kept,
            'recall': round(kept / total, 4) if total else None,
            'misses': misses,
        },
        'negatives': {
            'total': len(negatives),
            'keep': sum(1 for item in negatives if item['decision'] == 'keep'),
            'items': negatives,
        },
    }


def build_keep_context(role_name, name, address, keep_standard='legacy', role_detail=None):
    """Confirmation context for function_keep.

    ``legacy`` restores the old AC15 baseline: read-only getters and handler
    callees are not independently confirmed, mapped handlers carry an endpoint
    witness, and config-sourced chains are filtered. ``wide`` is the raw
    validator behavior used during cross-vendor rule collection.
    """
    context = {'entry_role': role_name}
    if keep_standard == 'legacy':
        endpoints = []
        strategy = (role_detail or {}).get('strategy')
        # A route-derived handler_callee (data-table / strcmp-chain) already
        # has endpoint reachability; only registration-only callees lack an
        # endpoint mapping. This keeps data-table handlers such as TRENDnet's
        # reachable callees while still filtering registration callees.
        endpoint_role = (role_name == 'handler'
                         or (role_name == 'handler_callee'
                             and strategy in {'data-table', 'strcmp-chain'}))
        if endpoint_role:
            endpoints = [{'endpoint': '(registered handler)',
                          'handler_address': address,
                          'handler_name': name,
                          'mapping_status': 'found',
                          'source': 'registration'}]
        context.update({'endpoints': endpoints,
                        'handler_only': True,
                        'readonly_filter': True,
                        'target_allowed': True,
                        'candidate_allowed': True})
    return context


def apply_legacy_confirmation(built, chains):
    """Apply function_judge and one conservative formatted-write filter."""
    judgment = function_judge.evaluate(built, chains, {'candidate_allowed': True})
    built['judge'] = judgment
    if built.get('decision') == 'keep' and judgment['decision'] != 'keep':
        built['decision'] = judgment['decision']
    # An external-wrapper source reaching only fprintf is a formatted
    # file/log write, not a confirmed memory write; keep it for review.
    sink = str((built.get('representative') or {}).get('sink') or '')
    if (built.get('decision') == 'keep'
            and (built.get('features') or {}).get('source_provenance') == 'external_wrapper'
            and sink == 'fprintf'):
        built['decision'] = 'filtered'
        built['filter_reason'] = 'external-wrapper-fprintf'
    return built


def validate_batch(batch_dir, config_path='config.json', limit=None, keep_standard='legacy'):
    batch_dir = Path(batch_dir)
    batch = json.loads((batch_dir / 'batch.json').read_text(encoding='utf-8'))
    config = agent.read_json(config_path)
    ida = agent.IDA(config)
    candidates = batch.get('candidates') or []
    if limit:
        candidates = candidates[:limit]
    roles = Counter()
    reachable = 0
    rows = []
    for candidate in candidates:
        function = candidate.get('function') or {}
        address = function.get('address')
        name = function.get('name') or ''
        if not address:
            roles['missing_address'] += 1
            continue
        role = entry_chain.role(ida, name, address)
        role_name = role.get('role')
        roles[role_name] += 1
        if role_name == 'unreachable':
            continue
        reachable += 1
        chains = statement_taint.analyze(ida, address)
        context = build_keep_context(role_name, name, address, keep_standard, role)
        built = function_keep.build(chains, [], name, address, context)
        if keep_standard == 'legacy':
            built = apply_legacy_confirmation(built, chains)
        rows.append({
            'id': candidate.get('id'),
            'function': name,
            'address': address,
            'role': role_name,
            'role_detail': {k: role.get(k) for k in ('role', 'via', 'strategy', 'confidence')},
            'decision': built.get('decision'),
            'chain_count': built.get('chain_count'),
            'keep_count': built.get('keep_count'),
            'review_count': built.get('review_count'),
            'demoted_count': built.get('demoted_count'),
            'unresolved_count': built.get('unresolved_count'),
            'chains': built.get('chains'),
        })
    counts = Counter(str(row.get('decision')) for row in rows)
    result = {
        'batch': str(batch_dir),
        'binary': batch.get('binary'),
        'candidates': len(candidates),
        'roles': dict(sorted(roles.items())),
        'reachable': reachable,
        'decisions': dict(sorted(counts.items())),
        'rows': rows,
    }
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--batch', required=True, help='batch-* directory containing batch.json')
    parser.add_argument('--config', default='config.json')
    parser.add_argument('--limit', type=int)
    parser.add_argument('--keep-standard', choices=['wide', 'legacy'], default='legacy',
                        help='legacy = restored AC15 baseline confirmation (default); '
                             'wide = raw cross-vendor validator behavior')
    parser.add_argument('--truth', help='Optional truth manifest (list or {cases: [...]})')
    parser.add_argument('--negatives', help='Optional labeled-negative manifest')
    parser.add_argument('--report')
    args = parser.parse_args()
    result = validate_batch(args.batch, args.config, args.limit,
                            keep_standard=args.keep_standard)
    if args.truth:
        truth_cases = _cases(json.loads(Path(args.truth).read_text(encoding='utf-8-sig')))
        negative_cases = (_cases(json.loads(Path(args.negatives).read_text(encoding='utf-8-sig')))
                          if args.negatives else None)
        result.update(summarize_truth(result['rows'], truth_cases, negative_cases))
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(text, encoding='utf-8')
    print(json.dumps({key: result[key] for key in
                      ('batch', 'binary', 'candidates', 'roles', 'reachable', 'decisions')},
                     ensure_ascii=False, indent=2))
    if 'truth' in result:
        print(json.dumps({'truth': result['truth'], 'negatives': result['negatives']},
                         ensure_ascii=False))
    for row in result['rows']:
        print(f"{row['address']:>8} {row['function']:<28} {row['role']:<16} "
              f"{row['decision']:<10} keep={row['keep_count']} review={row['review_count']} "
              f"demoted={row['demoted_count']} unresolved={row['unresolved_count']}")


if __name__ == '__main__':
    main()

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
import function_keep
import statement_taint


def validate_batch(batch_dir, config_path='config.json', limit=None):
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
        built = function_keep.build(chains, [], name, address)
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
    return {
        'batch': str(batch_dir),
        'binary': batch.get('binary'),
        'candidates': len(candidates),
        'roles': dict(sorted(roles.items())),
        'reachable': reachable,
        'decisions': dict(sorted(counts.items())),
        'rows': rows,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--batch', required=True, help='batch-* directory containing batch.json')
    parser.add_argument('--config', default='config.json')
    parser.add_argument('--limit', type=int)
    parser.add_argument('--report')
    args = parser.parse_args()
    result = validate_batch(args.batch, args.config, args.limit)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.report:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(text, encoding='utf-8')
    print(json.dumps({key: result[key] for key in
                      ('batch', 'binary', 'candidates', 'roles', 'reachable', 'decisions')},
                     ensure_ascii=False, indent=2))
    for row in result['rows']:
        print(f"{row['address']:>8} {row['function']:<28} {row['role']:<16} "
              f"{row['decision']:<10} keep={row['keep_count']} review={row['review_count']} "
              f"demoted={row['demoted_count']} unresolved={row['unresolved_count']}")


if __name__ == '__main__':
    main()

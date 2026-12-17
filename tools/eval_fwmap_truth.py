"""Align fwmap triage findings with a truth manifest and report recall.

Reads either a fwmap report.json or a plugin.fwmap.triage result JSON.
Matching is by normalized function address first, then function name.
Truth is counted as:
  any_chain    - a chain for the truth function exists (keep or demoted)
  kept         - at least one chain with verdict=keep
  confirmed    - at least one fwmap LLM review row with CONFIRMED
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def _addr(value):
    text = str(value or '').strip()
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _report_rows(data):
    """Return (chains, agent_rows) from a fwmap report or plugin result."""
    if isinstance(data.get('result'), dict) and 'findings' in data['result']:
        result = data['result']
        chains = []
        for item in result.get('findings') or []:
            chains.append({
                'function': item.get('function'),
                'address': item.get('address'),
                'sink': item.get('sink'),
                'sink_category': item.get('sink_category'),
                'verdict': item.get('verdict', 'keep'),
                'llm_verdict': item.get('llm_verdict'),
            })
        rows = result.get('agent_rows') or []
        return chains, rows
    chains, rows = [], []
    for binary in data.get('binaries') or []:
        for chain in binary.get('chain_list') or []:
            chains.append(chain)
    rows = data.get('agent_rows') or []
    return chains, rows


def _row_verdict(rows, chain):
    for row in rows:
        row_chain = row.get('chain') or {}
        if (row_chain.get('function') == chain.get('function')
                and row_chain.get('sink') == chain.get('sink')):
            return (row.get('judge') or {}).get('verdict')
    return None


def evaluate(truth, data):
    cases = truth.get('cases') or []
    chains, rows = _report_rows(data)
    indexed = []
    for chain in chains:
        indexed.append({
            'function': str(chain.get('function') or ''),
            'address': _addr(chain.get('address')),
            'sink': chain.get('sink'),
            'sink_category': chain.get('sink_category'),
            'verdict': chain.get('verdict', 'keep'),
            'llm': chain.get('llm_verdict') or _row_verdict(rows, chain),
        })
    results = []
    for case in cases:
        target_addr = _addr(case.get('address'))
        names = {str(case.get('name') or '').casefold(),
                 str(case.get('truth') or '').casefold()}
        matched = [row for row in indexed
                   if (target_addr is not None and row['address'] == target_addr)
                   or (row['function'] and row['function'].casefold() in names)]
        kept = [row for row in matched if row['verdict'] == 'keep']
        demoted = [row for row in matched if row['verdict'] != 'keep']
        confirmed = [row for row in matched
                     if row['llm'] == 'CONFIRMED' or row['verdict'] == 'CONFIRMED']
        if not matched:
            reason = 'no_chain'
        elif kept:
            reason = 'kept'
        else:
            reason = 'demoted_only'
        results.append({
            'name': case.get('name'),
            'address': case.get('address'),
            'label': case.get('label'),
            'cves': case.get('cves'),
            'matched_any': len(matched),
            'matched_kept': len(kept),
            'matched_demoted': len(demoted),
            'matched_confirmed': len(confirmed),
            'reason': reason,
            'sinks': sorted({str(row['sink']) for row in matched if row['sink']}),
            'functions': sorted({row['function'] for row in matched if row['function']}),
        })
    total = len(results)
    any_count = sum(1 for row in results if row['matched_any'])
    kept_count = sum(1 for row in results if row['matched_kept'])
    confirmed_count = sum(1 for row in results if row['matched_confirmed'])
    kept_chains = sum(1 for row in indexed if row['verdict'] == 'keep')
    unique_kept_functions = {
        (row['function'] or f"@{row['address']}").casefold()
        for row in indexed if row['verdict'] == 'keep'
    }
    kept_function_ratio = (
        round(kept_count / len(unique_kept_functions), 4)
        if unique_kept_functions else None)
    return {
        'truth_total': total,
        'any_chain': any_count,
        'kept': kept_count,
        'confirmed': confirmed_count,
        'chains_total': len(chains),
        'kept_chains': kept_chains,
        'unique_kept_functions': len(unique_kept_functions),
        'kept_function_cve_ratio': kept_function_ratio,
        'note': ('kept = truth functions with >=1 kept chain; '
                 'kept_chains counts chains; kept_function_cve_ratio = '
                 'truth functions kept / unique kept functions (CVE-label ratio, '
                 'not strict precision)'),
        'rows_total': len(rows),
        'recall_any_chain': round(any_count / total, 4) if total else None,
        'recall_kept': round(kept_count / total, 4) if total else None,
        'results': results,
        'misses': [row for row in results if not row['matched_kept']],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--truth', required=True)
    parser.add_argument('--report', required=True)
    parser.add_argument('--out')
    args = parser.parse_args()
    truth = json.loads(Path(args.truth).read_text(encoding='utf-8'))
    data = json.loads(Path(args.report).read_text(encoding='utf-8'))
    result = evaluate(truth, data)
    if args.out:
        Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=2),
                                  encoding='utf-8')
    summary = {key: result[key] for key in (
        'truth_total', 'any_chain', 'kept', 'confirmed',
        'recall_any_chain', 'recall_kept', 'chains_total',
        'kept_chains', 'unique_kept_functions', 'kept_function_cve_ratio')}
    print(json.dumps(summary, ensure_ascii=False))
    for miss in result['misses']:
        print(f"MISS {miss['name']} {miss['address']} reason={miss['reason']} "
              f"matched={miss['matched_any']} sinks={miss['sinks']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

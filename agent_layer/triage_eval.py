"""Combine triage candidate-selection coverage with agent review results."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_triage_selection(run_dirs):
    selected = {}
    for run_dir in run_dirs:
        state_path = Path(run_dir) / 'state.json'
        state = json.loads(state_path.read_text(encoding='utf-8-sig'))
        review = state.get('review') or {}
        for item in review.get('selected_candidates') or []:
            address = str(item.get('address') or '').lower()
            if address:
                selected[address] = item
    return selected


def selection_summary(selected, truth_cases, negative_cases):
    truth = {str(c['address']).lower() for c in truth_cases}
    negative = {str(c['address']).lower() for c in negative_cases}
    addresses = set(selected)
    return {
        'selected': len(addresses),
        'truth_total': len(truth),
        'truth_selected': len(addresses & truth),
        'truth_coverage': round(len(addresses & truth) / len(truth), 4) if truth else None,
        'negative_total': len(negative),
        'negative_selected': len(addresses & negative),
    }


def review_summary(review_payload, negative_payload, truth_cases, negative_cases):
    truth_labels = {str(c.get('label') or '') for c in truth_cases}
    results = review_payload.get('results') or []
    supported = [r for r in results if r.get('review_status') == 'supported']
    by_label = {}
    for result in results:
        label = result.get('label') or 'unknown'
        bucket = by_label.setdefault(label, {'total': 0, 'supported': 0})
        bucket['total'] += 1
        if result.get('review_status') == 'supported':
            bucket['supported'] += 1
    negative_results = negative_payload.get('results') or []
    negative_supported = [r for r in negative_results
                          if r.get('review_status') == 'supported']
    return {
        'truth_total': len(results),
        'truth_supported': len(supported),
        'truth_recall': round(len(supported) / len(results), 4) if results else None,
        'by_label': by_label,
        'negative_total': len(negative_results),
        'negative_supported': len(negative_supported),
        'truth_labels': sorted(truth_labels),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Combine triage selection and agent review metrics.')
    parser.add_argument('--triage-run', action='append', required=True)
    parser.add_argument('--review-eval', required=True)
    parser.add_argument('--negative-eval', required=True)
    parser.add_argument('--truth-cases', default='data/agent-cve35-seeded.json')
    parser.add_argument('--negative-cases', default='data/agent-objective-negative.json')
    parser.add_argument('--output', default='runs/agent-triage-eval.json')
    args = parser.parse_args(argv)
    truth = json.loads((ROOT / args.truth_cases).read_text(encoding='utf-8-sig'))['cases']
    negatives = json.loads((ROOT / args.negative_cases).read_text(encoding='utf-8-sig'))['cases']
    selected = load_triage_selection(args.triage_run)
    review = json.loads(Path(args.review_eval).read_text(encoding='utf-8-sig'))
    negative = json.loads(Path(args.negative_eval).read_text(encoding='utf-8-sig'))
    payload = {
        'triage_runs': args.triage_run,
        'selection': selection_summary(selected, truth, negatives),
        'review': review_summary(review, negative, truth, negatives),
        'coverage_note': 'selection covers all candidates; review is measured on labeled truth/negative cases',
    }
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    print('wrote', output)


if __name__ == '__main__':
    main()

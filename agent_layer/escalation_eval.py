"""Combine a first-pass run with an escalation pass on non-supported cases."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def combine(first, second):
    """Prefer a first-pass supported result; otherwise fill in a second-pass result."""
    second_by_case = {}
    for result in second.get('results', []):
        key = result.get('truth') or result.get('address') or result.get('case')
        second_by_case[key] = result
    combined = []
    for result in first.get('results', []):
        key = result.get('truth') or result.get('address') or result.get('case')
        if result.get('review_status') == 'supported':
            combined.append(dict(result, escalated=False))
            continue
        alternative = second_by_case.get(key)
        if alternative and alternative.get('review_status') == 'supported':
            combined.append(dict(alternative, escalated=True))
        else:
            combined.append(dict(result, escalated=False))
    return combined


def summarize(results):
    from agent_layer.cve35_eval import summarize as summarize_cve
    return summarize_cve(results)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Combine first and escalation CVE runs.')
    parser.add_argument('--first', required=True)
    parser.add_argument('--second', required=True)
    parser.add_argument('--output', default='runs/agent-cve35-escalated.json')
    args = parser.parse_args(argv)
    first = json.loads(Path(args.first).read_text(encoding='utf-8-sig'))
    second = json.loads(Path(args.second).read_text(encoding='utf-8-sig'))
    results = combine(first, second)
    payload = {'first': args.first, 'second': args.second,
               'results': results, 'summary': summarize(results)}
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(payload['summary'], ensure_ascii=False, indent=2))
    print('wrote', output)


if __name__ == '__main__':
    main()

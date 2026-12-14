"""Offline candidate-queue coverage against a truth set.

The agent can page ``candidate_queue``; this module runs that paging loop
directly and compares candidate function names with the AC15 truth list. It does
not call the model and does not decide keep.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from agent_layer import analysis_tools


def collect(ida, focus, page_size=100):
    """Page candidate_queue until exhausted; return unique candidate rows."""
    rows = []
    seen = set()
    offset = 0
    while True:
        result = analysis_tools.execute(
            ida, 'candidate_queue',
            {'focus': focus, 'offset': offset, 'count': page_size})
        for row in result.get('candidates') or []:
            key = str(row.get('address') or '').lower() or str(row.get('name') or '').lower()
            if key and key not in seen:
                seen.add(key)
                rows.append(row)
        following = result.get('next_offset')
        if following is None:
            return rows
        offset = following


def coverage(truth, candidates):
    """Compare truth function names with candidate function names (case-insensitive)."""
    if isinstance(truth, dict):
        names = truth.get('functions', truth)
    else:
        names = {}
    truth_names = {str(name).casefold() for name in names}
    candidate_names = {str(row.get('name') or '').casefold()
                       for row in candidates if row.get('name')}
    hits = sorted(truth_names & candidate_names)
    missing = sorted(truth_names - candidate_names)
    return {
        'truth_count': len(truth_names),
        'candidate_count': len(candidate_names),
        'hit_count': len(hits),
        'missing_count': len(missing),
        'hits': hits,
        'missing': missing,
    }


def run(ida, truth_path, focuses=('cmdi', 'overflow'), page_size=100):
    truth = json.loads(Path(truth_path).read_text(encoding='utf-8-sig'))
    rows = []
    counts = {}
    for focus in focuses:
        part = collect(ida, focus, page_size)
        counts[focus] = len(part)
        rows.extend(part)
    unique = {}
    for row in rows:
        key = str(row.get('address') or '').lower() or str(row.get('name') or '').lower()
        unique[key] = row
    result = coverage(truth, list(unique.values()))
    result['focus_counts'] = counts
    result['queue_count'] = len(unique)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check candidate_queue coverage against truth.')
    parser.add_argument('--truth', default='data/truth-ac15.json')
    parser.add_argument('--binary', help='ELF path; default uses config.json IDA binding')
    parser.add_argument('--focus', action='append', choices=['cmdi', 'overflow', 'general'])
    parser.add_argument('--page-size', type=int, default=100)
    args = parser.parse_args(argv)

    import agent

    config = agent.read_json('config.json')
    ida = agent.IDA(config)
    if args.binary:
        import hashlib
        path = Path(args.binary).resolve(strict=True)
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        agent.check_identity({'sha256': sha}, ida.metadata())
    result = run(ida, args.truth, tuple(args.focus or ('cmdi', 'overflow')), args.page_size)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

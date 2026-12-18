"""Function-level AC15 evaluation against the 35 NVD CVE functions.

The old 25-name CSV was built from a partial CVE search and changes whenever
the query changes, so it is not used here. The truth file lists every function
that an AC15 CVE description names; dead code is reported separately through
``entry_role`` instead of being counted as a false positive.

Usage:
    python truth_ac15.py <runs-directory> [more directories]

Each ``report.json`` under the directories is scored by its ``keep.decision``
and ``keep.entry_role`` fields.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

TRUTH_PATH = Path(__file__).resolve().parents[2] / 'data' / 'truth-ac15.json'


def load_truth(path=None):
    return json.loads(Path(path or TRUTH_PATH).read_text(encoding='utf-8-sig'))


def load_reports(paths):
    reports = []
    for root in paths:
        for report_path in sorted(Path(root).rglob('report.json')):
            try:
                report = json.loads(report_path.read_text(encoding='utf-8-sig'))
            except (OSError, ValueError):
                continue
            reports.append(report)
    return reports


def evaluate(reports, truth):
    functions = {name.lower() for name in truth.get('functions') or {}}
    rows = []
    for report in reports:
        keep = report.get('keep') or {}
        name = str(report.get('function') or '').lower()
        rows.append({'function': name,
                     'decision': keep.get('decision'),
                     'entry_role': keep.get('entry_role') or 'unknown',
                     'cve': name in functions})
    kept = [row for row in rows if row['decision'] == 'keep']
    reachable = [row for row in rows if row['entry_role'] != 'unreachable']
    confirmed = [row for row in kept if row['cve']]
    dead = [row for row in rows if row['entry_role'] == 'unreachable']
    missed = sorted(functions - {row['function'] for row in kept})
    return {
        'candidates': len(rows),
        'reachable': len(reachable),
        'kept': len(kept),
        'cve_functions': len(functions),
        'cve_kept': len(confirmed),
        'cve_missed': missed,
        'precision': round(len(confirmed) / len(kept), 4) if kept else None,
        'recall': round(len(confirmed) / len(functions), 4) if functions else None,
        'dead_code': sorted(row['function'] for row in dead),
        'kept_without_cve': sorted(row['function'] for row in kept if not row['cve']),
    }


def render(summary):
    lines = ['# AC15 truth evaluation', '',
             f"- candidates: {summary['candidates']}",
             f"- reachable: {summary['reachable']}",
             f"- kept: {summary['kept']}",
             f"- CVE functions kept: {summary['cve_kept']}/{summary['cve_functions']}",
             f"- precision: {summary['precision']}",
             f"- recall: {summary['recall']}",
             f"- dead code: {', '.join(summary['dead_code']) or '—'}",
             f"- CVE missed: {', '.join(summary['cve_missed']) or '—'}",
             f"- kept without CVE: {', '.join(summary['kept_without_cve']) or '—'}"]
    return '\n'.join(lines) + '\n'


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    summary = evaluate(load_reports(argv[1:]), load_truth())
    print(render(summary))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))

"""Summarize and compare Agent run directories (e.g. detail vs complete)."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path


def _tool_class(evidence):
    value = evidence.get('evidence_class')
    if value:
        return str(value)
    if str(evidence.get('tool') or '').startswith('plugin.'):
        return 'tool_reported'
    return 'local_evidence'


def summarize_run(run_dir, label=None):
    path = Path(run_dir)
    state_path = path / 'state.json'
    state = json.loads(state_path.read_text(encoding='utf-8'))
    evidence = [item for item in (state.get('evidence') or []) if isinstance(item, dict)]
    tool_counts = Counter(str(item.get('tool')) for item in evidence)
    class_counts = Counter(_tool_class(item) for item in evidence)
    findings = (state.get('review') or {}).get('findings') or []
    finding_counts = Counter(str(item.get('status')) for item in findings
                             if isinstance(item, dict))
    metrics = state.get('metrics') or {}
    summary = str((state.get('review') or {}).get('summary') or '')
    return {
        'label': label or path.name,
        'run_dir': str(path),
        'status': state.get('status'),
        'review_status': (state.get('review') or {}).get('status'),
        'rounds': state.get('round'),
        'tool_calls': state.get('tool_calls'),
        'elapsed_seconds': metrics.get('elapsed_seconds'),
        'evidence_count': len(evidence),
        'evidence_classes': dict(sorted(class_counts.items())),
        'tool_counts': dict(sorted(tool_counts.items())),
        'plugin_tools': sorted(name for name in tool_counts if name.startswith('plugin.')),
        'findings': len(findings),
        'finding_statuses': dict(sorted(finding_counts.items())),
        'summary': summary[:1000],
    }


def compare_runs(named_dirs):
    runs = [summarize_run(directory, label) for label, directory in named_dirs]
    comparison = {
        'runs': runs,
        'notes': [
            'elapsed_seconds comes from state.metrics; lower is faster but complete tools may trade calls for wall time.',
            'evidence_classes distinguish local_evidence from tool_reported hints.',
        ],
    }
    if len(runs) >= 2:
        base = runs[0]
        for row in runs[1:]:
            row['delta_vs_first'] = {
                'rounds': (row['rounds'] or 0) - (base['rounds'] or 0),
                'tool_calls': (row['tool_calls'] or 0) - (base['tool_calls'] or 0),
                'elapsed_seconds': (
                    round((row['elapsed_seconds'] or 0) - (base['elapsed_seconds'] or 0), 2)
                    if row['elapsed_seconds'] is not None and base['elapsed_seconds'] is not None
                    else None),
            }
    return comparison

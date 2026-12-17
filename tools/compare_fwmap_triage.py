"""Compare a direct fwmap triage report with our plugin triage result."""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_PATH = ROOT / 'plugins' / 'fwmap' / 'plugin.py'
spec = importlib.util.spec_from_file_location('fwmap_plugin', PLUGIN_PATH)
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)


def _load(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if isinstance(data, dict) and isinstance(data.get('result'), dict) and 'findings' in data['result']:
        return data['result']
    return plugin._triage_findings(data)


def _finding_key(item):
    return (str(item.get('function')), str(item.get('address')),
            str(item.get('sink')), str(item.get('verdict')),
            str(item.get('llm_verdict')), str(item.get('conclusion')))


def _binary_key(item):
    return {key: item.get(key) for key in (
        'path', 'role', 'arch', 'size', 'endpoints', 'chains', 'kept', 'demoted',
        'reviewed', 'sink_verified')}


def compare(reference, tool):
    diffs = []
    ref_stats = {k: v for k, v in (reference.get('stats') or {}).items() if k != 'elapsed'}
    tool_stats = {k: v for k, v in (tool.get('stats') or {}).items() if k != 'elapsed'}
    if ref_stats != tool_stats:
        diffs.append({'field': 'stats', 'reference': ref_stats, 'tool': tool_stats})
    ref_findings = sorted(reference.get('findings') or [], key=_finding_key)
    tool_findings = sorted(tool.get('findings') or [], key=_finding_key)
    if ref_findings != tool_findings:
        diffs.append({'field': 'findings', 'reference': len(ref_findings),
                      'tool': len(tool_findings),
                      'reference_only': [f for f in ref_findings if f not in tool_findings][:5],
                      'tool_only': [f for f in tool_findings if f not in ref_findings][:5]})
    if (reference.get('conclusions') or {}) != (tool.get('conclusions') or {}):
        diffs.append({'field': 'conclusions', 'reference': reference.get('conclusions'),
                      'tool': tool.get('conclusions')})
    ref_bins = sorted([_binary_key(b) for b in reference.get('binaries') or []],
                      key=lambda b: str(b.get('path')))
    tool_bins = sorted([_binary_key(b) for b in tool.get('binaries') or []],
                       key=lambda b: str(b.get('path')))
    if ref_bins != tool_bins:
        diffs.append({'field': 'binaries', 'reference': ref_bins, 'tool': tool_bins})
    return {
        'match': not diffs,
        'diffs': diffs,
        'reference': {'findings': len(ref_findings), 'conclusions': reference.get('conclusions'),
                      'stats': ref_stats},
        'tool': {'findings': len(tool_findings), 'conclusions': tool.get('conclusions'),
                 'stats': tool_stats},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True)
    parser.add_argument('--tool', required=True)
    parser.add_argument('--out')
    args = parser.parse_args()
    result = compare(_load(args.reference), _load(args.tool))
    if args.out:
        Path(args.out).write_text(json.dumps(result, ensure_ascii=False, indent=2),
                                  encoding='utf-8')
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['match'] else 1


if __name__ == '__main__':
    raise SystemExit(main())

"""One-command external-tool verification.

Human workflow:
  1. prepare the external tool/environment
  2. fill tools/tool_configs/<name>.json
  3. run: python tools/verify_tool.py fwmap --rootfs <rootfs>

It runs fwmap directly and through plugin.fwmap.triage with the same
arguments, compares the normalized findings/stats/conclusions, and writes a
verified marker only when they match. Existing runs can be reused with
--direct-report and --plugin-result.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_PATH = ROOT / 'plugins' / 'fwmap' / 'plugin.py'
COMPARE_PATH = ROOT / 'tools' / 'compare_fwmap_triage.py'


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_config(name, config_dir=None):
    folder = Path(config_dir) if config_dir else ROOT / 'tools' / 'tool_configs'
    path = folder / f'{name}.json'
    if not path.is_file():
        raise FileNotFoundError(f'tool config not found: {path}')
    config = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(config, dict) or config.get('name') != name:
        raise ValueError(f'invalid tool config: {path}')
    return config


def build_direct_args(config, rootfs, outdir):
    values = {'rootfs': str(rootfs), 'outdir': str(outdir)}
    args = []
    for item in config.get('direct_args') or []:
        try:
            args.append(str(item).format(**values))
        except KeyError as exc:
            raise ValueError(f'unknown placeholder in direct_args: {exc}') from None
    return args


def _normalize_file(path, compare):
    return compare._load(path)


def verify_reports(direct_report, plugin_result, compare):
    return compare.compare(_normalize_file(direct_report, compare),
                           _normalize_file(plugin_result, compare))


def run_verification(config, rootfs=None, direct_report=None, plugin_result=None,
                     timeout=None, outdir=None):
    compare = _load_module('compare_fwmap_triage', COMPARE_PATH)
    if direct_report and plugin_result:
        result = verify_reports(direct_report, plugin_result, compare)
        artifacts = {'direct_report': str(direct_report),
                     'plugin_result': str(plugin_result)}
        return result, artifacts
    if not rootfs:
        raise ValueError('--rootfs is required unless both --direct-report and --plugin-result are given')
    rootfs = Path(rootfs).expanduser().resolve()
    if not rootfs.is_dir():
        raise FileNotFoundError(f'rootfs not found: {rootfs}')
    stamp = time.strftime('%Y%m%d-%H%M%S')
    folder = Path(outdir) if outdir else ROOT / 'runs' / 'tool-verify' / f"{config['name']}-{stamp}"
    folder.mkdir(parents=True, exist_ok=True)
    plugin = _load_module('fwmap_plugin_verify', PLUGIN_PATH)
    direct_dir = folder / 'direct'
    direct_dir.mkdir(parents=True, exist_ok=True)
    args = build_direct_args(config, rootfs, direct_dir)
    run = plugin._run(args, timeout=int(timeout or config.get('timeout_seconds') or 3300))
    if not run.get('ok'):
        return ({'match': False, 'diffs': [{'field': 'direct_run',
                                            'reference': run.get('summary'),
                                            'tool': None}],
                 'reference': {}, 'tool': {}},
                {'direct_outdir': str(direct_dir)})
    direct_path = direct_dir / config.get('output', 'report.json')
    direct_report = direct_path
    if not direct_path.is_file():
        return ({'match': False, 'diffs': [{'field': 'direct_output',
                                            'reference': f'missing {direct_path}',
                                            'tool': None}],
                 'reference': {}, 'tool': {}},
                {'direct_outdir': str(direct_dir)})
    plugin_result_data = plugin._triage({'rootfs': str(rootfs)})
    plugin_path = folder / 'plugin-result.json'
    plugin_path.write_text(json.dumps(plugin_result_data, ensure_ascii=False, indent=2),
                           encoding='utf-8')
    if not plugin_result_data.get('ok'):
        return ({'match': False, 'diffs': [{'field': 'plugin_run',
                                            'reference': None,
                                            'tool': plugin_result_data.get('summary')}],
                 'reference': {}, 'tool': {}},
                {'direct_report': str(direct_report),
                 'plugin_result': str(plugin_path)})
    plugin_report = plugin_path
    result = verify_reports(direct_report, plugin_report, compare)
    artifacts = {'direct_outdir': str(direct_dir),
                 'direct_report': str(direct_report),
                 'plugin_result': str(plugin_path),
                 'plugin_report_json': (plugin_result_data.get('artifacts') or {}).get('report_json'),
                 'plugin_report_html': (plugin_result_data.get('artifacts') or {}).get('report_html')}
    return result, artifacts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tool', help='tool config name, e.g. fwmap')
    parser.add_argument('--rootfs', help='rootfs directory for a full run')
    parser.add_argument('--direct-report', help='reuse an existing direct fwmap report.json')
    parser.add_argument('--plugin-result', help='reuse an existing plugin triage result JSON')
    parser.add_argument('--outdir', help='verification output directory')
    parser.add_argument('--timeout', type=int)
    parser.add_argument('--marker', help='verified marker path (default bench/<tool>-tool-verification.json)')
    args = parser.parse_args()
    try:
        config = load_config(args.tool)
        result, artifacts = run_verification(
            config, rootfs=args.rootfs, direct_report=args.direct_report,
            plugin_result=args.plugin_result, timeout=args.timeout, outdir=args.outdir)
    except Exception as exc:  # noqa: BLE001
        print(f'VERIFY_FAILED: {exc}')
        return 2
    verified = bool(result.get('match'))
    stamp = time.strftime('%Y-%m-%dT%H:%M:%S')
    payload = {'schema': 'tool-verification/1', 'tool': args.tool, 'verified': verified,
               'created_at': stamp, 'result': result, 'artifacts': artifacts}
    marker = Path(args.marker) if args.marker else ROOT / 'bench' / f'{args.tool}-tool-verification.json'
    if not marker.is_absolute():
        marker = ROOT / marker
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    ref = result.get('reference') or {}
    tool = result.get('tool') or {}
    print(f"verify {args.tool}")
    print(f"direct: findings={ref.get('findings')} conclusions={ref.get('conclusions')}")
    print(f"plugin: findings={tool.get('findings')} conclusions={tool.get('conclusions')}")
    print(f"match={verified} diffs={len(result.get('diffs') or [])}")
    print(f"marker={marker}")
    print(f"VERIFIED={str(verified).lower()}")
    return 0 if verified else 1


if __name__ == '__main__':
    sys.exit(main())

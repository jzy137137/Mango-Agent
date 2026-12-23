"""Offline agent-tool capability audit (no LLM API, no IDA required for Ghidra backend).

Calls every local/raw tool in the agent surface for selected truth/miss/negative
functions and reports success/errors/timing/shape. Used before spending DeepSeek
credits: proves the tool layer is complete for the Ghidra backend.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent  # noqa: E402


def summarize(tool, result):
    if isinstance(result, dict):
        keys = list(result.keys())
        if tool == 'extract_chains':
            return {'keys': keys, 'count': result.get('count'), 'engine': result.get('engine')}
        if tool == 'entry_role':
            return {'keys': keys, 'role': (result.get('role') or {}).get('role'),
                    'via': (result.get('role') or {}).get('via')}
        if tool == 'classify_source':
            return {'keys': keys, 'classification': result.get('classification')}
        if tool in ('functions', 'string_page'):
            return {'keys': keys, 'returned': len(result.get('data') or []),
                    'next_offset': result.get('next_offset')}
        if tool == 'candidate_queue':
            return {'keys': keys, 'count': result.get('count'), 'returned': result.get('returned'),
                    'next_offset': result.get('next_offset')}
        if tool == 'decompiler_info':
            return {'keys': keys, 'lines': len(result.get('lines') or []),
                    'lvars': len(result.get('lvars') or [])}
        if tool == 'def_use':
            return {'keys': keys, 'events': len(result.get('events') or [])}
        if tool in ('flow_chains', 'backward_slices', 'map_endpoints', 'auth_profile', 'firmware_profile'):
            counts = {k: len(v) for k, v in result.items() if isinstance(v, list)}
            return {'keys': keys, 'counts': counts}
        return {'keys': keys}
    if isinstance(result, list):
        return {'list_len': len(result)}
    if isinstance(result, str):
        return {'str_len': len(result), 'head': result[:80].replace('\n', ' ')}
    return {'type': type(result).__name__}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--config', default=str(ROOT / 'config.ghidra.json'))
    p.add_argument('--truth', default=str(ROOT / 'bench' / 'accuracy-truth35-rebuild4-20261223.json'))
    p.add_argument('--negatives', default=str(ROOT / 'bench' / 'accuracy-negatives-rebuild4-20261223.json'))
    p.add_argument('--limit', type=int, default=0)
    p.add_argument('--out', default=str(ROOT / 'bench' / 'agent-tool-audit-ghidra-20261223.json'))
    args = p.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding='utf-8-sig'))
    ida = agent.create_ida(cfg)
    truth = json.loads(Path(args.truth).read_text(encoding='utf-8'))['cases']
    neg = json.loads(Path(args.negatives).read_text(encoding='utf-8'))['cases']
    cases = [dict(c, _kind='truth') for c in truth]
    # include the known hard miss + negatives as robustness cases
    seen = {c['address'] for c in cases}
    for c in neg:
        if c['address'] not in seen:
            cases.append(dict(c, _kind='negative'))
            seen.add(c['address'])
    if args.limit:
        cases = cases[:args.limit]

    firmware_tools = [
        ('functions', {'offset': 0, 'count': 30}),
        ('string_page', {'offset': 0, 'count': 30}),
        ('strings', {'query': 'deviceId'}),
        ('candidate_queue', {'focus': 'general', 'offset': 0, 'count': 5}),
        ('map_endpoints', {'address': '0x955ec'}),
        ('auth_profile', {'address': '0x955ec'}),
        ('firmware_profile', {}),
        ('classify_source', {'name': 'FUN_0002ba8c'}),
    ]
    rows = []
    per_tool = {}
    t_all = time.time()
    # one-time firmware tools on first case; still record
    print('firmware tools...', flush=True)
    fw_results = []
    for tool, tool_args in firmware_tools:
        t = time.time()
        try:
            r = ida.execute(tool, tool_args)
            fw_results.append({'tool': tool, 'ok': True, 'seconds': round(time.time() - t, 2),
                               'shape': summarize(tool, r)})
        except Exception as exc:  # noqa: BLE001
            fw_results.append({'tool': tool, 'ok': False, 'seconds': round(time.time() - t, 2),
                               'error': type(exc).__name__ + ': ' + str(exc)[:240]})
        print(' ', fw_results[-1], flush=True)

    for c in cases:
        name, addr = c['name'], c['address']
        calls = [
            ('function_by_name', {'name': name}),
            ('function_at', {'address': addr}),
            ('decompile', {'address': addr}),
            ('decompiler_info', {'address': addr}),
            ('def_use', {'address': addr}),
            ('callers', {'address': addr}),
            ('callees', {'address': addr}),
            ('xrefs', {'address': addr}),
            ('extract_chains', {'address': addr}),
            ('entry_role', {'name': name}),
            ('flow_chains', {'address': addr}),
            ('backward_slices', {'address': addr}),
            ('map_endpoints', {'address': addr}),
            ('auth_profile', {'address': addr}),
        ]
        row = {'case': name, 'address': addr, 'kind': c.get('_kind'), 'tools': []}
        for tool, tool_args in calls:
            t = time.time()
            try:
                r = ida.execute(tool, tool_args)
                rec = {'tool': tool, 'ok': True, 'seconds': round(time.time() - t, 2),
                       'shape': summarize(tool, r)}
            except Exception as exc:  # noqa: BLE001
                rec = {'tool': tool, 'ok': False, 'seconds': round(time.time() - t, 2),
                       'error': type(exc).__name__ + ': ' + str(exc)[:240]}
            row['tools'].append(rec)
            st = per_tool.setdefault(tool, {'ok': 0, 'fail': 0, 'errors': []})
            if rec['ok']:
                st['ok'] += 1
            else:
                st['fail'] += 1
                if len(st['errors']) < 3:
                    st['errors'].append({'case': name, 'error': rec['error']})
        rows.append(row)
        print('case', row.get('case'), 'done', flush=True)

    summary = {tool: {'ok': st['ok'], 'fail': st['fail'], 'errors': st['errors']}
               for tool, st in per_tool.items()}
    out = {'schema': 'agent-tool-audit/1', 'date': '2026-12-23',
           'config': args.config, 'binary': cfg.get('ghidra_dump_path'),
           'firmware_tools': fw_results, 'summary': summary,
           'total_seconds': round(time.time() - t_all, 1), 'cases': rows}
    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'out': str(outp), 'cases': len(rows), 'total_seconds': out['total_seconds'],
                      'summary': summary}, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()

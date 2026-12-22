"""Export a precomputed IDA evidence pack for offline/satellite runs.

Run this on the ground (or on a machine with IDA open) while the loopback IDA
MCP service is available. The resulting pack is read by
``agent.EvidencePackBackend`` (config: ida_backend=evidence_pack + ida_pack_path)
so a satellite run can use precomputed evidence without IDA or network.

Usage:
  python tools/export_ida_pack.py --out bench/ida-pack-....json --seed 0x53014 --radius 1
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent  # noqa: E402


def key(method, params):
    return (str(method) + '|' +
            json.dumps(params or {}, sort_keys=True, ensure_ascii=False,
                       separators=(',', ':')))


def main():
    parser = argparse.ArgumentParser(description='Export IDA MCP responses into an offline evidence pack')
    parser.add_argument('--config', default=str(ROOT / 'config.json'))
    parser.add_argument('--out', required=True, help='output pack JSON')
    parser.add_argument('--seed', action='append', default=[],
                        help='seed function address (0x...) or exact name; repeatable; required')
    parser.add_argument('--catalog-count', type=int, default=30, help='functions/strings initial pages')
    parser.add_argument('--strings-count', type=int, default=200,
                        help='strings kept for offline list_strings_filter fallback')
    parser.add_argument('--radius', type=int, default=1, help='neighbor expansion depth')
    parser.add_argument('--max-functions', type=int, default=8, help='max functions to export')
    args = parser.parse_args()
    if not args.seed:
        parser.error('--seed is required')
    if not 1 <= args.catalog_count <= 100 or not 1 <= args.strings_count <= 500:
        parser.error('catalog-count must be 1..100; strings-count must be 1..500')

    config = agent.read_json(args.config)
    ida = agent.IDA({**config, 'ida_backend': 'mcp'})
    metadata = ida.metadata()
    responses = {}
    errors = []

    def call(method, params, record_error=True):
        try:
            value = ida.rpc(method, params)
            responses[key(method, params)] = value
            return value
        except Exception as exc:
            if record_error:
                errors.append({'method': method, 'params': params, 'error': str(exc)[:200]})
            return None

    call('get_metadata', {})
    funcs = call('list_functions', {'offset': 0, 'count': args.catalog_count})
    strings_page = call('list_strings', {'offset': 0, 'count': args.strings_count})
    strings = strings_page.get('data') if isinstance(strings_page, dict) else []
    if not isinstance(strings, list):
        strings = []

    queue = deque()
    visited = set()
    known_names = set()
    for seed in args.seed:
        value = seed.strip()
        if value.lower().startswith('0x'):
            function = call('get_function_by_address', {'address': value})
        else:
            function = call('get_function_by_name', {'name': value})
        if isinstance(function, dict) and function.get('address'):
            queue.append((str(function['address']), 0))
            if function.get('name'):
                known_names.add(str(function['name']))
        else:
            errors.append({'seed': value, 'error': 'seed function not found'})

    exported = []
    while queue and len(exported) < max(1, args.max_functions):
        address, depth = queue.popleft()
        if address.lower() in visited:
            continue
        visited.add(address.lower())
        function = call('get_function_by_address', {'address': address})
        if isinstance(function, dict) and function.get('name'):
            name = str(function['name'])
            if name not in known_names:
                known_names.add(name)
                call('get_function_by_name', {'name': name})
        call('decompile_function', {'address': address})
        call('get_decompiler_info', {'address': address})
        call('get_def_use', {'address': address})
        callers = call('get_callers', {'function_address': address})
        callees = call('get_callees', {'function_address': address})
        xrefs = call('get_xrefs_to', {'address': address})
        exported.append({'address': address, 'name': (function or {}).get('name'), 'depth': depth})
        if depth >= args.radius:
            continue
        neighbors = []
        for block in (callers, callees):
            if isinstance(block, list):
                for item in block:
                    if isinstance(item, dict):
                        if item.get('address'):
                            neighbors.append(str(item['address']))
                        nested = item.get('function')
                        if isinstance(nested, dict) and nested.get('address'):
                            neighbors.append(str(nested['address']))
        if isinstance(xrefs, list):
            for item in xrefs:
                if isinstance(item, dict) and isinstance(item.get('function'), dict):
                    neighbors.append(str(item['function'].get('address') or ''))
        for neighbor in neighbors:
            if neighbor and neighbor.lower() not in visited:
                queue.append((neighbor, depth + 1))

    pack = {
        'schema': 'ida-evidence-pack/1',
        'created_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'source': {'binary': metadata.get('path'), 'module': metadata.get('module'),
                   'sha256': metadata.get('sha256')},
        'metadata': metadata,
        'responses': responses,
        'strings': strings,
        'exported_functions': exported,
        'errors': errors,
        'limits': ['precomputed evidence from IDA MCP at export time',
                   'missing RPCs fail closed as tool errors; no live IDA is contacted offline',
                   'string filter uses the exported first %d strings only' % len(strings)],
    }
    out = Path(args.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(pack, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
    print(json.dumps({'out': str(out), 'bytes': out.stat().st_size,
                      'responses': len(responses), 'functions': len(exported),
                      'strings': len(strings), 'errors': len(errors)}, ensure_ascii=False))


if __name__ == '__main__':
    main()

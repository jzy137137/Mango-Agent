"""Build a Ghidra-derived handler map for entry_chain (no IDA, no truth labels).

Inputs:
  - dump directory (functions.json, strings.json, xrefs.json)
  - ExtractHandlers.java text output (or --run-ghidra with project/scratch)
Output:
  <dump>/handlers.json  {handlers: {addr: {name, via, strategy}}, ...}

Combines:
  1. ExtractHandlers.java rows (registration / strcmp-chain / prefix)
  2. data-reference table heuristic: a caller that references >= 20 distinct
     function starts via data refs is a handler registration table; its target
     functions are handlers (covers handlers whose slots Ghidra stores as
     data inside the registration function's literal table)
  3. route dispatchers: functions referencing route-like strings (/goform/...,
     .asp, etc.) are treated as handlers (lower confidence)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ROUTE_RE = re.compile(r'(?:/goform/|/cgi-bin/|\.cgi|\.asp|/boafrm/)', re.I)
ROUTE_SHAPE = re.compile(r'^[A-Za-z0-9_./*-]{1,128}$')
STATE_EXCLUDE = ('MIME',)


def _route_like(text):
    body = str(text or '').strip()
    if not body or not ROUTE_SHAPE.match(body):
        return False
    # Must match one of entry_chain's ROUTE_QUERIES (not every absolute path).
    return bool(ROUTE_RE.search(body))


def parse_extract_output(text):
    rows = []
    for line in text.splitlines():
        if 'ExtractHandlers.java>' not in line:
            continue
        s = re.sub(r'\s*\(GhidraScript\)\s*$', '', line.split('ExtractHandlers.java>', 1)[1].strip())
        if s.startswith('{'):
            try:
                rows.append(json.loads(s))
            except ValueError:
                pass
    return rows


def build_map(dump_dir, extract_text, min_table_refs=20):
    dump = Path(dump_dir)
    funcs = json.loads((dump / 'functions.json').read_text(encoding='utf-8'))
    strings = json.loads((dump / 'strings.json').read_text(encoding='utf-8'))
    xrefs = json.loads((dump / 'xrefs.json').read_text(encoding='utf-8'))
    by_addr = {int(f['address'], 16): f for f in funcs}
    by_name = {f['name']: f for f in funcs}
    handlers = {}

    def add(addr, name, via, strategy, confidence='medium'):
        if addr in by_addr and addr not in handlers:
            handlers[addr] = {'name': name or by_addr[addr]['name'], 'via': via,
                              'strategy': strategy, 'confidence': confidence}

    rows = parse_extract_output(extract_text)
    for r in rows:
        h = r.get('handler') or ''
        if not h:
            continue
        try:
            a = int(h, 16)
        except ValueError:
            continue
        add(a, r.get('handler_name') or '', r.get('uri'), r.get('strategy') or 'registration',
            r.get('confidence') or 'medium')

    # data-reference table heuristic
    caller_targets = defaultdict(set)
    for target, refs in xrefs.items():
        try:
            t = int(target, 16)
        except ValueError:
            continue
        if t not in by_addr:
            continue
        for ref in refs:
            if ref.get('type') == 'data' and ref.get('function'):
                try:
                    c = int(ref['function']['address'], 16)
                except ValueError:
                    continue
                caller_targets[c].add(t)
    table_sources = []
    for c, targets in caller_targets.items():
        if len(targets) >= min_table_refs:
            table_sources.append({'caller': hex(c), 'name': by_addr.get(c, {}).get('name'),
                                  'distinct_targets': len(targets)})
            for t in targets:
                add(t, by_addr[t]['name'], 'data-table-ref:' + hex(c), 'ghidra-data-table')

    # route dispatcher heuristic
    route_addrs = set()
    for s in strings:
        if _route_like(s.get('string')):
            try:
                route_addrs.add(int(s['address'], 16))
            except ValueError:
                pass
    dispatchers = set()
    for a in route_addrs:
        for ref in xrefs.get(hex(a), []):
            fn = ref.get('function') or {}
            if fn.get('address'):
                try:
                    dispatchers.add(int(fn['address'], 16))
                except ValueError:
                    pass
    for a in sorted(dispatchers):
        add(a, by_addr[a]['name'] if a in by_addr else '', 'route-dispatcher',
            'ghidra-route-dispatcher', 'low')

    return {'schema': 'ghidra-handler-map/1',
            'note': 'derived from Ghidra dump only (ExtractHandlers + data-ref table + route dispatchers); no truth labels',
            'handlers': {hex(a): v for a, v in sorted(handlers.items())},
            'sources': {'extract_rows': len(rows), 'table_sources': table_sources,
                        'route_dispatchers': len(dispatchers)},
            'counts': {'handlers': len(handlers)}}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--dump-dir', default=str(ROOT / 'bench' / 'ghidra-dump-rebuild4-20261223'))
    p.add_argument('--extract-output', default=str(ROOT / 'experiments' / 'ghidra-handlers-rebuild4.txt'))
    p.add_argument('--min-table-refs', type=int, default=20)
    p.add_argument('--out', default='')
    args = p.parse_args()
    out = build_map(args.dump_dir, Path(args.extract_output).read_text(encoding='utf-8'),
                    args.min_table_refs)
    outp = Path(args.out) if args.out else Path(args.dump_dir) / 'handlers.json'
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'out': str(outp), 'counts': out['counts'],
                      'sources': out['sources']}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

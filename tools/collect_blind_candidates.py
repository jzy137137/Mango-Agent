"""Collect blind candidate roles from the current IDA binary (no truth used).

Pages candidate_queue(focus=general), calls entry_role for every candidate and
writes a roles JSON consumed by tools/run_blind_ranked.py. Reusable for AC20 /
other firmwares once IDA is opened on that binary.

Requires a working IDA MCP. Unit-testable with a fake IDA object.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def collect(ida, focus='general', page_size=100, max_pages=100):
    rows = []
    offset = 0
    for _ in range(max_pages):
        r = ida.execute('candidate_queue', {'focus': focus, 'offset': offset, 'count': page_size})
        rows.extend(r.get('candidates') or [])
        nxt = r.get('next_offset')
        if nxt is None or nxt <= offset:
            break
        offset = nxt
    out = []
    for row in rows:
        name = row.get('name') or ''
        role = None
        try:
            er = ida.execute('entry_role', {'name': name})
            rr = er.get('role') if isinstance(er, dict) else None
            role = rr.get('role') if isinstance(rr, dict) else rr
        except Exception as exc:  # noqa: BLE001
            role = 'ERR:' + str(exc)[:80]
        out.append({'address': row.get('address'), 'name': name,
                    'sinks': row.get('sinks') or [], 'role': role})
    return out


def enrich_with_handlers(ida, rows, handlers_json):
    """Append handler-map handlers missing from candidate_queue (no truth).

    candidate_queue only returns callers of a fixed dangerous-sink list; some
    real handlers (e.g. AC20 formSetRebootTimer / AC18 formSetMacFilterCfg)
    never enter that queue.  The handler map is built from registration/route
    tables only, so adding its remaining handlers keeps the blind selection
    truth-free.  Roles are re-checked with entry_role; newly added rows carry
    source='handler-map' and an empty sinks list (ordered after queued rows).
    """
    data = json.loads(Path(handlers_json).read_text(encoding='utf-8'))
    handlers = data.get('handlers') or {}
    have_addr = {str(r.get('address', '')).lower() for r in rows}
    have_name = {str(r.get('name', '')).casefold() for r in rows}
    added = []
    for addr, info in handlers.items():
        name = info.get('name') if isinstance(info, dict) else info
        if not name or not addr:
            continue
        a = str(addr).lower()
        if a in have_addr or str(name).casefold() in have_name:
            continue
        role = 'handler'
        try:
            er = ida.execute('entry_role', {'name': name})
            rr = er.get('role') if isinstance(er, dict) else None
            role = rr.get('role') if isinstance(rr, dict) else rr
        except Exception:  # noqa: BLE001
            pass
        added.append({'address': a, 'name': name, 'sinks': [],
                      'role': role or 'handler',
                      'source': 'handler-map', 'via': info.get('via') if isinstance(info, dict) else ''})
        have_addr.add(a); have_name.add(str(name).casefold())
    return rows + added, added


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--config', default=str(ROOT / 'config.json'))
    p.add_argument('--focus', default='general')
    p.add_argument('--out', required=True)
    p.add_argument('--include-handlers', action='store_true',
                   help='append handler-map handlers missing from candidate_queue (no truth)')
    p.add_argument('--handlers-json', default='', help='handler map path for --include-handlers')
    args = p.parse_args()
    import agent  # local import so unit tests with fake IDA need no config
    cfg = json.loads(Path(args.config).read_text(encoding='utf-8-sig'))
    ida = agent.create_ida(cfg)
    meta = {}
    try:
        meta = ida.metadata() or {}
    except Exception:  # noqa: BLE001
        meta = {}
    rows = collect(ida, focus=args.focus)
    added = []
    if args.include_handlers:
        hp = args.handlers_json
        if not hp:
            dump = cfg.get('ghidra_dump_path')
            if dump:
                hp = str(Path(dump) / 'handlers.json')
        if not hp or not Path(hp).is_file():
            raise SystemExit('--include-handlers needs --handlers-json or config ghidra_dump_path/handlers.json')
        rows, added = enrich_with_handlers(ida, rows, hp)
    binary = meta.get('binary') or meta.get('source_binary') or meta.get('path') or ''
    sha = ''
    try:
        if binary and Path(binary).is_file():
            sha = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    except OSError:
        sha = ''
    out = {'schema': 'blind-candidate-roles/1', 'date': '2026-12-23',
           'binary': binary, 'binary_sha256': sha, 'focus': args.focus,
           'total': len(rows), 'candidates': rows,
           'include_handlers': bool(args.include_handlers),
           'added_from_handler_map': len(added),
           'note': 'candidate_queue + entry_role only; no truth labels or CVE data used'
                   + ('; plus handler-map handlers missing from queue' if args.include_handlers else '')}
    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    from collections import Counter
    print(json.dumps({'out': str(outp), 'total': len(rows),
                      'roles': dict(Counter(r['role'] for r in rows)),
                      'added_from_handler_map': len(added),
                      'binary': binary, 'sha256': sha[:16]}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

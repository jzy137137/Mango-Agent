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


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--config', default=str(ROOT / 'config.json'))
    p.add_argument('--focus', default='general')
    p.add_argument('--out', required=True)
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
           'note': 'candidate_queue + entry_role only; no truth labels or CVE data used'}
    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    from collections import Counter
    print(json.dumps({'out': str(outp), 'total': len(rows),
                      'roles': dict(Counter(r['role'] for r in rows)),
                      'binary': binary, 'sha256': sha[:16]}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

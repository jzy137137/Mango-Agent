"""Build AC18 extended truth (explicit function-name truth33 + route/token heuristic).

Heuristic additions are secondary/manual-review-pending; explicit truth33 stays primary.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NVD = Path(r'D:\chatgpt\mango-agent\data\nvd.sqlite3')
DUMP = ROOT / 'bench' / 'ghidra-dump-rebuild4-20261223'
BASE = ROOT / 'bench' / 'ac18-truth33-20261223.json'
OUT = ROOT / 'bench' / 'ac18-truth-extended-20261223.json'
SKIP = {'system', 'strcpy', 'sprintf', 'memcpy', 'strcat', 'sscanf', 'main', 'init',
        'initipaddrinfo', 'geteachip', 'getiptype', 'getnetworkiplen', 'time', 'open',
        'read', 'write', 'close', 'free', 'copy', 'printf', 'atoi', 'strlen', 'strcmp',
        'strncmp', 'memset', 'fopen', 'fclose', 'fread', 'fwrite', 'puts', 'perror',
        'stat', 'malloc', 'memmove', 'strncpy', 'strncat', 'strtod', 'strtol', 'exit',
        'sleep', 'rand', 'srand', 'strstr', 'strchr'}


def main():
    funcs = json.loads((DUMP / 'functions.json').read_text(encoding='utf-8'))
    fmap = {f['name'].casefold(): f for f in funcs}
    fnames = set(fmap)
    base = json.loads(BASE.read_text(encoding='utf-8'))['cases']
    con = sqlite3.connect(NVD)
    rows = con.execute("select distinct c.cve_id,c.description from cves c join terms t "
                       "on t.cve_id=c.cve_id where lower(t.term)='ac18'").fetchall()
    mapped = {}
    for cve, desc in rows:
        dl = desc.lower()
        label = ('overflow' if ('overflow' in dl or 'out-of-bounds write' in dl)
                 else ('cmdi' if any(k in dl for k in ('command injection', 'command execution',
                                                       'shell metacharacters', 'os command',
                                                       'execute arbitrary command', 'rce')) else None))
        if not label:
            continue
        toks = {t.lower() for t in re.findall(r'[A-Za-z_][A-Za-z0-9_]*', desc)}
        cands = {fmap[t]['name'] for t in toks if t in fnames and t not in SKIP}
        if not cands:
            for route in re.findall(r'/goform/([A-Za-z0-9_]+)', desc):
                rl = route.lower()
                cm = [f['name'] for f in funcs
                      if f['name'].casefold() == rl
                      or f['name'].casefold() in ('form' + rl, 'from' + rl)
                      or (len(rl) >= 6 and f['name'].casefold().endswith(rl))]
                if len(cm) == 1:
                    cands.add(cm[0])
        if len(cands) == 1:
            f = fmap[next(iter(cands)).casefold()]
            e = mapped.setdefault(f['address'], {'name': f['name'], 'address': f['address'],
                                                 'label': label, 'cves': set()})
            e['cves'].add(cve)
    allc = {}
    for c in base:
        allc[c['address']] = {'name': c['name'], 'address': c['address'], 'label': c.get('label'),
                              'focus': c.get('focus'), 'cves': set(c.get('cves') or [])}
    for addr, e in mapped.items():
        t = allc.setdefault(addr, {'name': e['name'], 'address': addr, 'label': e['label'],
                                   'focus': e['label'], 'cves': set()})
        t['cves'].update(e['cves'])
    cases = sorted([{'name': e['name'], 'address': e['address'], 'label': e['label'],
                     'focus': e['focus'], 'cves': sorted(e['cves'])} for e in allc.values()],
                   key=lambda x: x['name'])
    out = {'schema': 'accuracy-truth/1', 'date': '2026-12-23',
           'binary': r'D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin',
           'binary_sha256': 'addecb1e2d5e7befe200b75d925c52d84f3d60db5f18c1071136648e0f70d388',
           'source': 'AC18 truth33 (explicit function names) + heuristic route/token mapping of route-only AC18 CVEs',
           'notes': ['EXTENDED / secondary truth: 15 functions added heuristically; manual review pending.',
                     'Explicit truth33 remains primary.', 'Heuristic skips common C library names; ambiguous mappings skipped.'],
           'total': len(cases), 'cases': cases}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print('extended', len(cases), 'new', len(set(allc) - {c['address'] for c in base}))


if __name__ == '__main__':
    main()

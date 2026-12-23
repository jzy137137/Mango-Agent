"""Build a Ghidra offline dump for the second decompiler backend.

Runs Ghidra headless via surface_scan.ghidra.collect:
  1) import + analyze the binary, run ExportAgentDump.java -> functions/strings/xrefs/memory/metadata
  2) process the saved project, run DecompileFuncs.java in batches -> decompile.json

The dump is consumed by agent.GhidraDumpBackend (config: ida_backend=ghidra_dump,
ghidra_dump_path=<dir>). No IDA, no LLM API.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from surface_scan import ghidra  # noqa: E402

PREFIX = re.compile(r'^.*?DecompileFuncs\.java>\s?')
SUFFIX = re.compile(r'\s*\(GhidraScript\)\s*$')


def parse_decompile(out):
    blocks = {}
    cur_name = cur_addr = None
    buf = []
    for raw in out.splitlines():
        line = PREFIX.sub('', raw)
        line = SUFFIX.sub('', line)
        s = line
        i = s.find('=====')
        if i >= 0:
            j = s.find('=====', i + 5)
            if j > i:
                inner = s[i + 5:j].strip()
                if inner == 'END' or inner.startswith('END '):
                    if cur_addr:
                        blocks[cur_addr] = {'name': cur_name, 'code': '\n'.join(buf)}
                    cur_name = cur_addr = None
                    buf = []
                    continue
                if ' @ ' in inner:
                    head, tail = inner.split(' @ ', 1)
                    cur_name = head.strip()
                    cur_addr = '0x' + tail.strip().lower().lstrip('0x')
                    buf = []
                    continue
        if cur_addr is not None:
            k = line.find('C| ')
            if k >= 0:
                buf.append(line[k + 3:])
    return blocks


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--binary', default=r'D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin')
    p.add_argument('--out-dir', default=str(ROOT / 'bench' / 'ghidra-dump-rebuild4-20261223'))
    p.add_argument('--project-dir', default=str(ROOT / 'experiments' / 'ghidra-dump-proj'))
    p.add_argument('--scratch-dir', default=str(ROOT / 'experiments' / 'ghidra-dump-scratch'))
    p.add_argument('--timeout', type=int, default=900)
    p.add_argument('--batch', type=int, default=80)
    p.add_argument('--limit', type=int, default=0)
    p.add_argument('--addresses', default='', help='comma list or JSON file of function addresses to decompile')
    p.add_argument('--no-decompile', action='store_true')
    p.add_argument('--skip-export', action='store_true', help='reuse existing dump files/project')
    args = p.parse_args()
    binary = Path(args.binary).resolve()
    out_dir = Path(args.out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    project = Path(args.project_dir); scratch = Path(args.scratch_dir)
    project.mkdir(parents=True, exist_ok=True); scratch.mkdir(parents=True, exist_ok=True)
    home = ghidra.ghidra_home()
    print('ghidra home', home, flush=True)

    if not args.skip_export:
        t = time.time()
        out = ghidra.collect(home, project, scratch, args.timeout,
                             ['-import', str(binary), '-overwrite'],
                             'ExportAgentDump.java', str(out_dir))
        (out_dir / 'ghidra-export.log').write_text(out, encoding='utf-8')
        print('export elapsed', round(time.time() - t, 1), 'chars', len(out), flush=True)
        print('\n'.join(out.splitlines()[-8:]), flush=True)

    # enrich metadata with hashes from the real binary
    meta_path = out_dir / 'metadata.json'
    meta = json.loads(meta_path.read_text(encoding='utf-8'))
    raw = binary.read_bytes()
    meta.update({'sha256': hashlib.sha256(raw).hexdigest(),
                 'md5': hashlib.md5(raw).hexdigest(),
                 'crc32': '0x%08x' % (zlib.crc32(raw) & 0xffffffff),
                 'filesize': '0x%x' % len(raw),
                 'source_binary': str(binary), 'backend': 'ghidra_dump'})
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    functions = json.loads((out_dir / 'functions.json').read_text(encoding='utf-8'))
    strings = json.loads((out_dir / 'strings.json').read_text(encoding='utf-8'))
    print('functions', len(functions), 'strings', len(strings),
          'base', meta.get('base'), 'size', meta.get('size'), 'sha', meta['sha256'][:16], flush=True)

    if args.no_decompile:
        print('skip decompile', flush=True)
        return
    decompile_path = out_dir / 'decompile.json'
    existing = {}
    if decompile_path.is_file():
        try:
            existing = json.loads(decompile_path.read_text(encoding='utf-8'))
        except ValueError:
            existing = {}
    addresses = [f['address'] for f in functions]
    if args.addresses:
        raw_addrs = args.addresses
        if Path(raw_addrs).is_file():
            raw_addrs = Path(raw_addrs).read_text(encoding='utf-8')
        wanted = [x.strip() for x in raw_addrs.replace('\n', ',').split(',') if x.strip()]
        wanted = ['0x' + x.lower().lstrip('0x') for x in wanted]
        addresses = [a for a in addresses if a.lower() in set(wanted)]
    if args.limit:
        addresses = addresses[:args.limit]
    todo = [a for a in addresses if a not in existing]
    print('decompile total', len(addresses), 'todo', len(todo), flush=True)
    t = time.time()
    for start in range(0, len(todo), args.batch):
        chunk = todo[start:start + args.batch]
        out = ghidra.collect(home, project, scratch, args.timeout,
                             ['-process', binary.name],
                             'DecompileFuncs.java', ','.join(chunk))
        parsed = parse_decompile(out)
        existing.update(parsed)
        decompile_path.write_text(json.dumps(existing, ensure_ascii=False), encoding='utf-8')
        print('decompile batch', start // args.batch + 1, 'got', len(parsed),
              'total', len(existing), 'elapsed', round(time.time() - t, 1), flush=True)
    # summary
    summary = {'functions': len(functions), 'strings': len(strings),
               'decompiled': len(existing), 'binary': str(binary),
               'sha256': meta['sha256'], 'base': meta.get('base'),
               'size': meta.get('size')}
    (out_dir / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()

"""Optional fwmap adapter plugin for firmware profile/discovery hints.

The plugin invokes the local hhd-yry/fwmap CLI as an external tool and returns
summaries only. Its output is firmware context, not vulnerability evidence.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _find_source():
    candidates = []
    env = os.environ.get('FWMAP_SOURCE')
    if env:
        candidates.append(Path(env))
    # mango-sync/plugins/fwmap/plugin.py -> chatgpt/ -> sibling fwmap/fwmap-main
    candidates.append(ROOT.parents[2] / 'fwmap' / 'fwmap-main')
    candidates.append(Path(r'D:\chatgpt\fwmap\fwmap-main'))
    for item in candidates:
        if (item / 'fwmap' / '__main__.py').is_file():
            return item
    return None


def _run(args, timeout):
    source = _find_source()
    if source is None:
        return {'ok': False, 'summary': 'fwmap source not found (set FWMAP_SOURCE)'}
    command = [sys.executable, '-X', 'utf8', '-m', 'fwmap'] + list(args)
    env = dict(os.environ)
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    previous = env.get('PYTHONPATH')
    env['PYTHONPATH'] = str(source) + (os.pathsep + previous if previous else '')
    try:
        proc = subprocess.run(command, cwd=str(source), env=env, capture_output=True,
                              text=True, encoding='utf-8', errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'summary': f'fwmap timed out after {timeout}s'}
    except OSError as exc:
        return {'ok': False, 'summary': f'could not start fwmap: {exc}'}
    if proc.returncode:
        tail = (proc.stderr or proc.stdout or '').strip().splitlines()[-3:]
        return {'ok': False, 'summary': 'fwmap failed: ' + ' / '.join(tail)[-500:]}
    return {'ok': True, 'stdout': proc.stdout, 'stderr': proc.stderr, 'source': str(source)}


def _doctor(_args):
    result = _run(['doctor'], timeout=60)
    if not result.get('ok'):
        if str(result.get('summary', '')).startswith('fwmap failed'):
            return {'ok': True, 'tool': 'doctor', 'environment_ok': False,
                    'summary': result.get('summary'), 'hint_only': True,
                    'provenance': 'fwmap'}
        return result
    lines = [line.strip() for line in (result.get('stdout') or '').splitlines() if line.strip()]
    return {'ok': True, 'tool': 'doctor', 'environment_ok': True,
            'summary': ' | '.join(lines[-6:])[:1000],
            'hint_only': True, 'provenance': 'fwmap'}


def _scan(args):
    rootfs = Path(str(args.get('rootfs') or '')).expanduser()
    if not rootfs.is_dir():
        return {'ok': False, 'summary': f'rootfs not found: {rootfs}'}
    with tempfile.TemporaryDirectory(prefix='fwmap-scan-') as temp:
        target = Path(temp) / 'scan.json'
        result = _run(['scan', str(rootfs), '--json', str(target), '--top', '5'], timeout=180)
        if not result.get('ok'):
            return result
        try:
            data = json.loads(target.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError):
            return {'ok': False, 'summary': 'fwmap scan did not produce valid JSON'}
        targets = data.get('targets') or []
        top = []
        for row in sorted(targets, key=lambda item: int(item.get('score') or 0), reverse=True)[:5]:
            top.append({
                'path': row.get('path'), 'arch': row.get('arch'), 'role': row.get('role'),
                'score': row.get('score'), 'endpoints': (row.get('endpoints') or [])[:5],
                'dangerous': (row.get('dangerous') or [])[:6],
            })
        return {
            'ok': True, 'tool': 'scan', 'rootfs': str(rootfs),
            'files_seen': data.get('files_seen'), 'elf_count': data.get('elf_count'),
            'top_targets': top, 'hint_only': True, 'provenance': 'fwmap',
            'summary': f"files={data.get('files_seen')} elfs={data.get('elf_count')} "
                       f"top={top[0].get('path') if top else 'none'}",
        }


def _routes(args):
    binary = Path(str(args.get('binary') or '')).expanduser()
    if not binary.is_file():
        return {'ok': False, 'summary': f'binary not found: {binary}'}
    rootfs = str(args.get('rootfs') or '')
    with tempfile.TemporaryDirectory(prefix='fwmap-routes-') as temp:
        target = Path(temp) / 'routes.json'
        command = ['routes', str(binary), '--no-llm', '--json', str(target)]
        if rootfs:
            command += ['--rootfs', rootfs]
        result = _run(command, timeout=240)
        if not result.get('ok'):
            return result
        try:
            data = json.loads(target.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError):
            return {'ok': False, 'summary': 'fwmap routes did not produce valid JSON'}
        routes = data.get('routes') or []
        mechanism = data.get('mechanism') or data.get('plan', {}).get('mechanism')
        return {
            'ok': True, 'tool': 'routes', 'binary': str(binary),
            'mechanism': mechanism, 'route_count': len(routes),
            'routes': routes[:8], 'hint_only': True, 'provenance': 'fwmap',
            'summary': f"mechanism={mechanism} routes={len(routes)}",
        }


def main():
    request = json.load(sys.stdin)
    arguments = request.get('arguments') or {}
    tool = request.get('tool')
    if tool == 'doctor':
        result = _doctor(arguments)
    elif tool == 'scan':
        result = _scan(arguments)
    elif tool == 'routes':
        result = _routes(arguments)
    else:
        result = {'ok': False, 'summary': f'unknown tool: {tool}'}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()

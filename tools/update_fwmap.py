"""Check and update the local fwmap checkout.

fwmap is developed as an external Git repository. Keeping a git clone (rather
than a downloaded zip snapshot) lets this project follow upstream updates
without changing the Agent or its plugin interface.

Usage:
    python tools/update_fwmap.py --check
    python tools/update_fwmap.py
    python tools/update_fwmap.py --check --no-fetch
    python tools/update_fwmap.py --smoke-binary <firmware-binary>

The script only fast-forwards a clean checkout. It then runs `fwmap doctor` and
the plugin manifest test, so a CLI/output change from upstream is visible
before the new version is used for analysis.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _candidate_sources():
    candidates = []
    env = os.environ.get('FWMAP_SOURCE')
    if env:
        candidates.append(Path(env))
    candidates.extend([
        ROOT.parent / 'fwmap' / 'fwmap-upstream',
        ROOT.parent / 'fwmap' / 'fwmap-main',
        Path(r'D:\chatgpt\fwmap\fwmap-upstream'),
        Path(r'D:\chatgpt\fwmap\fwmap-main'),
    ])
    return candidates


def find_source(explicit=None):
    candidates = ([Path(explicit)] if explicit else []) + _candidate_sources()
    for item in candidates:
        if (item / 'fwmap' / '__main__.py').is_file():
            return item
    return None


def _git(source, args):
    return subprocess.run(['git', '-C', str(source)] + list(args),
                          capture_output=True, text=True, encoding='utf-8',
                          errors='replace')


def _git_ok(source, args):
    result = _git(source, args)
    return result.returncode == 0


def _env():
    env = dict(os.environ)
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    java_home = env.get('FWMAP_JAVA_HOME') or env.get('JAVA_HOME')
    if not java_home:
        java = shutil.which('java')
        if java:
            parent = Path(java).resolve().parent
            if (parent / 'java.exe').is_file() or (parent / 'java').is_file():
                java_home = str(parent)
            elif (parent / 'bin' / 'java.exe').is_file() or (parent / 'bin' / 'java').is_file():
                java_home = str(parent)
    if java_home:
        env['FWMAP_JAVA_HOME'] = java_home
        env['JAVA_HOME'] = java_home
        env['PATH'] = java_home + os.pathsep + env.get('PATH', '')
    return env


def _find_ghidra(source):
    for var in ('FWMAP_GHIDRA', 'GHIDRA_HOME', 'GHIDRA_INSTALL_DIR'):
        value = os.environ.get(var)
        if value:
            return value
    bases = [
        source / 'tools',
        source.parent / 'fwmap-main' / 'tools',
        source.parent / 'fwmap-upstream' / 'tools',
        Path(r'D:\chatgpt\fwmap\fwmap-main\tools'),
    ]
    for base in bases:
        if not base.is_dir():
            continue
        for candidate in sorted(base.glob('ghidra*')):
            if ((candidate / 'support' / 'analyzeHeadless.bat').is_file()
                    or (candidate / 'support' / 'analyzeHeadless').is_file()):
                return str(candidate)
    return None


def main():
    parser = argparse.ArgumentParser(description='Check/update the external fwmap git checkout.')
    parser.add_argument('--source', help='Path to fwmap checkout (default: FWMAP_SOURCE / sibling clone)')
    parser.add_argument('--check', action='store_true', help='Only check; do not pull')
    parser.add_argument('--no-fetch', action='store_true', help='Skip git fetch (offline check)')
    parser.add_argument('--no-validate', action='store_true', help='Skip doctor/plugin validation')
    parser.add_argument('--smoke-binary', help='Optional binary path to run a read-only routes smoke')
    parser.add_argument('--smoke-rootfs', help='Optional rootfs for the routes smoke')
    args = parser.parse_args()

    source = find_source(args.source)
    if source is None:
        print('fwmap checkout not found. Clone it first:')
        print('  git clone https://github.com/hhd-yry/fwmap.git D:\\chatgpt\\fwmap\\fwmap-upstream')
        return 2
    if not (source / '.git').exists():
        print(f'fwmap source is not a git checkout: {source}')
        print('Replace the snapshot with a git clone to receive updates:')
        print('  git clone https://github.com/hhd-yry/fwmap.git D:\\chatgpt\\fwmap\\fwmap-upstream')
        return 2

    env = _env()
    env['FWMAP_SOURCE'] = str(source)
    ghidra = _find_ghidra(source)
    if ghidra:
        env.setdefault('FWMAP_GHIDRA', ghidra)
        env.setdefault('GHIDRA_HOME', ghidra)
    report = {'source': str(source), 'check_only': args.check, 'fetched': False}
    if ghidra:
        report['ghidra'] = ghidra
    dirty = _git(source, ['status', '--porcelain'])
    if dirty.stdout.strip():
        print('Local fwmap checkout has uncommitted changes; refusing to update:')
        print(dirty.stdout.strip()[:1000])
        return 2
    report['before'] = _git(source, ['rev-parse', 'HEAD']).stdout.strip()

    if not args.no_fetch:
        fetched = _git(source, ['fetch', '--prune', '--tags'])
        if fetched.returncode != 0:
            print('git fetch failed:')
            print((fetched.stderr or fetched.stdout or '').strip()[-1000:])
            return 1
        report['fetched'] = True

    upstream = _git(source, ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}'])
    target_ref = upstream.stdout.strip() if upstream.returncode == 0 else ''
    if not target_ref:
        for candidate in ('origin/main', 'origin/master'):
            if _git_ok(source, ['rev-parse', '--verify', candidate]):
                target_ref = candidate
                break
    if not target_ref:
        print('No upstream branch found; set an upstream or update manually.')
        return 1
    target = _git(source, ['rev-parse', target_ref]).stdout.strip()
    report['target_ref'] = target_ref
    report['target'] = target
    behind = _git(source, ['log', '--oneline', f'HEAD..{target_ref}'])
    pending = [line for line in behind.stdout.splitlines() if line.strip()]
    report['pending'] = pending
    if pending:
        print(f'{len(pending)} upstream commit(s) behind {target_ref}:')
        for line in pending[:20]:
            print('  ' + line)
    else:
        print('fwmap is up to date.')

    if pending and not args.check:
        pulled = _git(source, ['pull', '--ff-only'])
        if pulled.returncode != 0:
            print('git pull --ff-only failed:')
            print((pulled.stderr or pulled.stdout or '').strip()[-1000:])
            return 1
        report['after'] = _git(source, ['rev-parse', 'HEAD']).stdout.strip()
        print(f'updated: {report["before"][:12]} -> {report["after"][:12]}')
    else:
        report['after'] = report['before']

    if not args.no_validate:
        doctor = subprocess.run([sys.executable, '-X', 'utf8', '-m', 'fwmap', 'doctor'],
                                cwd=str(source), env=env, capture_output=True, text=True,
                                encoding='utf-8', errors='replace')
        report['doctor_exit'] = doctor.returncode
        tail = [line for line in (doctor.stdout or '').splitlines() if line.strip()][-12:]
        print('--- fwmap doctor ---')
        print('\n'.join(tail))
        plugin_test = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / 'agent.py'), 'plugin', 'test'],
                                     cwd=str(ROOT), env=env, capture_output=True, text=True,
                                     encoding='utf-8', errors='replace')
        report['plugin_test_exit'] = plugin_test.returncode
        print('--- plugin test ---')
        print((plugin_test.stdout or plugin_test.stderr or '').strip()[-800:])
        if args.smoke_binary:
            sys.path.insert(0, str(ROOT))
            from plugin_system import PluginRegistry
            registry = PluginRegistry()
            arguments = {'binary': args.smoke_binary}
            if args.smoke_rootfs:
                arguments['rootfs'] = args.smoke_rootfs
            result = registry.execute('plugin.fwmap.routes', arguments)
            report['routes_smoke'] = result.get('result')
            print('--- routes smoke ---')
            print(json.dumps(report['routes_smoke'], ensure_ascii=False)[:800])
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

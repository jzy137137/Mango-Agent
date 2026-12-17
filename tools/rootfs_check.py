"""Diagnose vendor rootfs layout, including *_ro overlay directories.

Some firmware rootfs trees keep read-only payloads in etc_ro/ and
webroot_ro/ and create /etc and /webroot at boot (e.g. rcS copies them).
A generic checker such as fwmap check then warns about "missing etc", which
is a layout convention rather than an incomplete unpack. This helper reports
the actual layout, detects the boot-time copy, and can build a lightweight
analysis view with etc -> etc_ro / webroot -> webroot_ro aliases.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

STANDARD_DIRS = ('bin', 'sbin', 'etc', 'lib', 'usr')
ALIAS_SUFFIX = '_ro'


def _is_dir(path):
    try:
        return Path(path).is_dir()
    except OSError:
        return False


def inspect(rootfs):
    root = Path(rootfs).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f'rootfs not found: {root}')
    top = sorted(item.name for item in root.iterdir())
    dirs = [name for name in top if _is_dir(root / name)]
    files = [name for name in top if (root / name).is_file()]
    aliases = {}
    for name in dirs:
        if name.endswith(ALIAS_SUFFIX) and len(name) > len(ALIAS_SUFFIX):
            base = name[:-len(ALIAS_SUFFIX)]
            if base not in top:
                aliases[base] = name
    missing_standard = [name for name in STANDARD_DIRS if name not in top]
    # Look for the boot-time copy that explains the _ro layout.
    copy_hints = []
    for name in dirs:
        if not name.endswith(ALIAS_SUFFIX):
            continue
        base = name[:-len(ALIAS_SUFFIX)]
        for relative in ('init.d/rcS', 'init.d/rcS.sh', 'inittab'):
            candidate = root / name / relative
            if not candidate.is_file():
                continue
            try:
                text = candidate.read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
            if base in text and f'/{base}' in text:
                copy_hints.append(f'{name}/{relative} references /{base}')
                break
    warnings = []
    if aliases:
        warnings.append(
            'vendor _ro layout: ' + ', '.join(f'{base}<-{source}' for base, source in aliases.items())
            + '; a generic "missing etc/webroot" warning is likely a false positive')
    if missing_standard:
        warnings.append('missing standard dirs: ' + ', '.join(missing_standard))
    if not copy_hints and aliases:
        warnings.append('no boot-time copy hint found; verify the *_ro convention manually')
    return {
        'schema': 'rootfs-layout/1',
        'rootfs': str(root),
        'top_level_dirs': dirs,
        'top_level_files': files[:50],
        'file_count': sum(1 for _ in root.rglob('*') if _.is_file()),
        'elf_count': _elf_count(root),
        'layout': 'vendor_ro' if aliases else 'standard',
        'aliases': aliases,
        'boot_copy_hints': copy_hints,
        'missing_standard': missing_standard,
        'warnings': warnings,
        'conclusion': (
            'incomplete-looking warnings are likely layout false positives'
            if aliases and missing_standard else 'layout looks standard'),
    }


def _elf_count(root):
    count = 0
    for path in root.rglob('*'):
        if not path.is_file():
            continue
        try:
            with path.open('rb') as stream:
                if stream.read(4) == b'\x7fELF':
                    count += 1
        except OSError:
            continue
    return count


def _join(target, link):
    target = Path(target).resolve()
    link = Path(link)
    if link.exists() or link.is_symlink():
        return
    if os.name == 'nt':
        completed = subprocess.run(
            ['cmd', '/c', 'mklink', '/J', str(link), str(target)],
            capture_output=True, text=True)
        if completed.returncode != 0:
            shutil.copytree(target, link)
    else:
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:
            shutil.copytree(target, link)


def make_view(rootfs, view):
    """Create an analysis view with etc/webroot aliases; original rootfs untouched."""
    root = Path(rootfs).expanduser().resolve()
    view = Path(view).expanduser().resolve()
    if view == root or root in view.parents:
        raise ValueError('view must be outside the original rootfs')
    if view.exists():
        raise FileExistsError(f'view already exists: {view}')
    view.mkdir(parents=True)
    info = inspect(root)
    aliases = info['aliases']
    for item in sorted(root.iterdir(), key=lambda p: p.name):
        name = item.name
        if name in aliases:
            # The *_ro source is linked under its alias below; skip duplicate.
            continue
        destination = view / name
        if item.is_dir():
            _join(item, destination)
        else:
            shutil.copy2(item, destination)
    for base, source in aliases.items():
        if (view / base).exists():
            continue
        _join(root / source, view / base)
    return {'view': str(view), 'aliases': aliases, 'inspect': info}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('rootfs')
    parser.add_argument('--view', help='create an analysis view with *_ro aliases')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    try:
        info = inspect(args.rootfs)
        result = info
        if args.view:
            result = {'layout': info, 'view': make_view(args.rootfs, args.view)}
    except Exception as exc:  # noqa: BLE001
        print(f'ERROR: {exc}')
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())

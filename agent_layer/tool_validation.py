"""Controlled candidate-tool validation for the tool discovery workflow.

This is deliberately NOT an automatic installer. It produces a plan by default;
cloning and command execution require explicit approval flags. The sandbox is
only a directory + clean environment, not a security boundary. Untrusted or
dynamic tools should be validated in a VM/container instead.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SANDBOX = ROOT / 'tool-sandbox'
DEFAULT_INDEX = ROOT / 'plugins' / 'toolsearch' / 'index.json'
SENSITIVE_ENV = re.compile(r'(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)', re.I)
MAX_OUTPUT = 4000


def load_index(path=None):
    path = Path(path or DEFAULT_INDEX)
    data = json.loads(path.read_text(encoding='utf-8'))
    tools = data.get('tools') if isinstance(data, dict) else None
    if not isinstance(tools, list):
        raise ValueError('tool index has no tools list')
    return {str(item.get('id')): item for item in tools
            if isinstance(item, dict) and item.get('id')}


def load_candidate(path):
    """Load a toolsearch candidate card (new candidate not yet in the index).

    The card is an untrusted discovery lead; only identity fields used by the
    sandbox flow are read. Nothing in it is executed.
    """
    data = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if not isinstance(data, dict) or data.get('schema') != 'tool-search-candidate/1':
        raise ValueError('candidate JSON requires schema tool-search-candidate/1')
    tool_id = str(data.get('id') or '').strip()
    name = str(data.get('name') or '').strip()
    repo = str(data.get('repo') or '').strip()
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', tool_id):
        raise ValueError('candidate JSON requires a safe id ([a-z][a-z0-9_-]{0,47})')
    if not name or not repo.startswith('https://github.com/'):
        raise ValueError('candidate JSON requires name and a https://github.com/ repo')
    return {'id': tool_id, 'name': name, 'repo': repo,
            'license': data.get('license') or 'unknown',
            'safety': data.get('safety') or 'local_read_only_static'}


def _clean_env():
    env = dict(os.environ)
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    removed = []
    for key in list(env):
        if SENSITIVE_ENV.search(key):
            removed.append(key)
            env.pop(key, None)
    return env, sorted(removed)


def _run(command, cwd, timeout, shell=False, env=None):
    try:
        proc = subprocess.run(command, cwd=str(cwd), env=env or _clean_env()[0],
                              capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=timeout, shell=shell)
        return {'returncode': proc.returncode,
                'stdout': (proc.stdout or '')[-MAX_OUTPUT:],
                'stderr': (proc.stderr or '')[-MAX_OUTPUT:]}
    except subprocess.TimeoutExpired as exc:
        return {'returncode': None, 'timeout': True,
                'stdout': (exc.stdout or '')[-MAX_OUTPUT:] if isinstance(exc.stdout, str) else '',
                'stderr': (exc.stderr or '')[-MAX_OUTPUT:] if isinstance(exc.stderr, str) else ''}


def _git(args, cwd, timeout=120):
    return _run(['git'] + list(args), cwd, timeout=timeout, shell=False)


def get_commit(repo_dir):
    result = _git(['rev-parse', 'HEAD'], repo_dir)
    if result.get('returncode') == 0:
        return (result.get('stdout') or '').strip()
    return None


def plan_validation(entry, sandbox_root=None, commit=None,
                    setup_command=None, smoke_command=None, depth=None):
    target = Path(sandbox_root or DEFAULT_SANDBOX) / str(entry.get('id', 'candidate'))
    warnings = [
        'Directory/environment isolation only; not a security sandbox.',
        'Use a VM/container for untrusted binaries or dynamic execution.',
        'Cloning and running commands require explicit approval flags.',
    ]
    dynamic = 'dynamic' in str(entry.get('safety', '')).lower()
    if dynamic:
        warnings.append('Dynamic tool: do not run outside an isolated VM/container.')
    return {
        'tool': entry.get('id'),
        'name': entry.get('name'),
        'repo': entry.get('repo'),
        'license': entry.get('license'),
        'safety': entry.get('safety'),
        'sandbox': str(target),
        'pinned_commit': commit or None,
        'clone_depth': depth,
        'setup_command': setup_command,
        'smoke_command': smoke_command,
        'requires': {
            'approve_clone': True,
            'approve_run': bool(setup_command or smoke_command),
            'approve_dynamic': dynamic,
        },
        'warnings': warnings,
        'status': 'plan_only',
    }


def validate_candidate(entry, sandbox_root=None, commit=None,
                       setup_command=None, smoke_command=None,
                       approve_clone=False, approve_run=False,
                       approve_dynamic=False, timeout=180,
                       expected_smoke_exit=0, depth=None, reuse_clone=False):
    root = Path(sandbox_root or DEFAULT_SANDBOX)
    plan = plan_validation(entry, root, commit, setup_command, smoke_command, depth)
    target = Path(plan['sandbox'])
    if not approve_clone and not reuse_clone:
        return plan
    if plan['requires']['approve_dynamic'] and not approve_dynamic:
        return {**plan, 'status': 'refused_dynamic',
                'error': 'dynamic tool requires --approve-dynamic and isolated VM/container'}
    if target.exists() and any(target.iterdir()) and not reuse_clone:
        return {**plan, 'status': 'refused_existing_sandbox',
                'error': f'sandbox is not empty: {target}'}
    if reuse_clone and not (target / '.git').exists():
        return {**plan, 'status': 'refused_missing_clone',
                'error': f'no existing git sandbox to reuse: {target}'}
    root.mkdir(parents=True, exist_ok=True)
    if not reuse_clone:
        target.mkdir(parents=True, exist_ok=True)
    env, removed = _clean_env()
    report = dict(plan)
    report.update({'status': 'cloning', 'env_removed': removed,
                   'approve_clone': True, 'approve_run': bool(approve_run),
                   'approve_dynamic': bool(approve_dynamic),
                   'reused_clone': bool(reuse_clone)})
    if not reuse_clone:
        clone_args = ['clone']
        if depth:
            clone_args += ['--depth', str(depth)]
        clone_args += [str(entry.get('repo')), str(target)]
        clone = _git(clone_args, root)
        report['clone'] = clone
        if clone.get('returncode') != 0:
            report['status'] = 'clone_failed'
            return report
    if commit:
        checkout = _git(['checkout', '--detach', str(commit)], target)
        report['checkout'] = checkout
        if checkout.get('returncode') != 0:
            report['status'] = 'checkout_failed'
            return report
    report['commit'] = get_commit(target)
    report['shallow'] = bool(depth)
    report['pinned'] = bool(commit)
    if not commit:
        report['warnings'] = report['warnings'] + [
            'No --commit supplied; validation is not version-pinned.']
    if setup_command:
        if not approve_run:
            report['setup'] = {'skipped': True, 'reason': 'approve_run not set'}
        else:
            report['setup'] = _run(setup_command, target, timeout, shell=True, env=env)
            if report['setup'].get('returncode') != 0:
                report['status'] = 'setup_failed'
                return report
    if smoke_command:
        if not approve_run:
            report['smoke'] = {'skipped': True, 'reason': 'approve_run not set'}
            report['status'] = 'cloned_unvalidated'
            return report
        report['smoke'] = _run(smoke_command, target, timeout, shell=True, env=env)
        if report['smoke'].get('returncode') == expected_smoke_exit:
            report['status'] = 'smoke_passed'
        else:
            report['status'] = 'smoke_failed'
        return report
    report['status'] = 'cloned_unvalidated'
    return report


def write_report(report, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    return path

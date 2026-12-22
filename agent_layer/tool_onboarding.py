"""One-command external tool onboarding: validate -> scaffold -> test -> optional promote.

This orchestrates the existing controlled pieces. It never bypasses explicit
approval: the caller must pass ``approved=True`` (the CLI's --approve or an
interactive y confirmation). Dynamic tools still require separate approval.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from . import plugin_scaffold, tool_validation
from plugin_system import PluginRegistry

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SANDBOX = ROOT.parent / 'tool-sandbox'
DEFAULT_PROMOTE_ROOT = ROOT / 'plugins'


def _read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def resolve_entry(recipe):
    raw = recipe.get('tool')
    indexed = False
    if isinstance(raw, str):
        entry = tool_validation.load_index().get(raw)
        if entry is None:
            raise ValueError(f'tool id not in index: {raw}')
        entry = dict(entry)
        indexed = True
    elif isinstance(raw, dict):
        entry = dict(raw)
        idx = tool_validation.load_index()
        indexed = str(entry.get('id')) in idx
    else:
        raise ValueError('recipe.tool must be an indexed id or an inline tool card')
    for field in ('id', 'name', 'repo'):
        if not str(entry.get(field) or '').strip():
            raise ValueError(f'tool.{field} is required')
    entry.setdefault('description', '')
    entry.setdefault('license', 'unknown')
    entry.setdefault('safety', 'local_read_only_static')
    return entry, indexed


def resolve_adapter_spec(recipe, base_dir=None):
    spec = recipe.get('adapter_spec')
    if isinstance(spec, dict):
        return spec
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError('recipe.adapter_spec is required (inline object or JSON path)')
    path = Path(spec)
    if not path.is_absolute() and base_dir:
        path = Path(base_dir) / path
    return _read_json(path)


def _prevalidated_evidence(recipe, base_dir, entry):
    """Return validated evidence for a candidate whose sandbox smoke already passed.

    The recipe must point at a ``tool-search-validation/1`` report containing the
    candidate with status ``smoke_passed``. This skips clone/setup/smoke during
    onboarding; the caller still has to pass --approve and the generated plugin
    still has to pass plugin_test before promotion.
    """
    value = recipe.get('prevalidated')
    if not value:
        return None
    if isinstance(value, str):
        report_path = value
        expected_id = entry['id']
    elif isinstance(value, dict):
        report_path = value.get('report') or value.get('path')
        expected_id = value.get('tool') or entry['id']
    else:
        raise ValueError('recipe.prevalidated must be a report path or object')
    if not isinstance(report_path, str) or not report_path.strip():
        raise ValueError('recipe.prevalidated requires a report path')
    path = Path(report_path)
    if not path.is_absolute() and base_dir:
        path = Path(base_dir) / path
    evidence = _read_json(path)
    if not isinstance(evidence, dict) or evidence.get('schema') != 'tool-search-validation/1':
        raise ValueError('prevalidated report must have schema tool-search-validation/1')
    if str(evidence.get('status') or '') != 'smoke_passed':
        raise ValueError('prevalidated report status must be smoke_passed')
    candidates = evidence.get('candidates')
    if not isinstance(candidates, list):
        raise ValueError('prevalidated report has no candidates list')
    match = None
    for item in candidates:
        if isinstance(item, dict) and str(item.get('id')) == str(expected_id):
            match = item
            break
    if match is None:
        raise ValueError(f'tool {expected_id!r} not found in prevalidated report')
    if str(match.get('status') or evidence.get('status')) != 'smoke_passed':
        raise ValueError(f'tool {expected_id!r} is not smoke_passed in prevalidated report')
    return {'report': str(path), 'tool': expected_id, 'status': 'smoke_passed'}


def build_plan(recipe, base_dir=None):
    entry, indexed = resolve_entry(recipe)
    adapter_spec = resolve_adapter_spec(recipe, base_dir)
    plugin_scaffold.validate_spec(adapter_spec)
    prevalidated = _prevalidated_evidence(recipe, base_dir, entry)
    if adapter_spec.get('id') != entry['id']:
        raise ValueError('adapter_spec.id must match tool.id')
    sandbox_root = Path(recipe.get('sandbox_root') or DEFAULT_SANDBOX)
    plugin_outdir = Path(recipe.get('plugin_outdir') or
                         (sandbox_root / f"{entry['id']}-plugin" / 'plugins'))
    promote = bool(recipe.get('promote'))
    promote_root = Path(recipe.get('promote_root') or DEFAULT_PROMOTE_ROOT)
    dynamic = 'dynamic' in str(entry.get('safety', '')).lower()
    validation_plan = tool_validation.plan_validation(
        entry, sandbox_root, recipe.get('commit'), recipe.get('setup_command'),
        recipe.get('smoke_command'), recipe.get('depth'))
    scaffold_plan = plugin_scaffold.scaffold(adapter_spec, plugin_outdir, approve_write=False)
    plugin_test = recipe.get('plugin_test') or None
    if plugin_test is not None:
        if not isinstance(plugin_test, dict) or not plugin_test.get('tool'):
            raise ValueError('recipe.plugin_test must contain a tool name')
        if not isinstance(plugin_test.get('arguments', {}), dict):
            raise ValueError('recipe.plugin_test.arguments must be an object')
    preflight = recipe.get('preflight') or []
    if not isinstance(preflight, list) or any(not isinstance(item, str) or not item.strip()
                                              for item in preflight):
        raise ValueError('recipe.preflight must be a list of non-empty command strings')
    environment = recipe.get('environment') or adapter_spec.get('environment') or {}
    if not isinstance(environment, dict):
        raise ValueError('recipe.environment must be an object')
    return {
        'tool': {k: entry.get(k) for k in ('id', 'name', 'repo', 'license', 'safety')},
        'indexed': indexed,
        'dynamic': dynamic,
        'sandbox': str(sandbox_root / entry['id']),
        'commit': recipe.get('commit'),
        'depth': recipe.get('depth'),
        'reuse_clone': bool(recipe.get('reuse_clone')),
        'setup_command': recipe.get('setup_command'),
        'smoke_command': recipe.get('smoke_command'),
        'timeout': recipe.get('timeout', 180),
        'plugin_outdir': str(plugin_outdir),
        'plugin_tools': [item['name'] for item in adapter_spec['tools']],
        'plugin_test': plugin_test,
        'environment': environment,
        'preflight': preflight,
        'promote': promote,
        'promote_target': str(promote_root / entry['id']) if promote else None,
        'approve_dynamic_required': dynamic,
        'prevalidated': prevalidated,
        'warnings': validation_plan['warnings'] + [
            'This is directory/env isolation, not a VM/container security sandbox.',
        ] + (['Prevalidated sandbox evidence reused; clone/setup/smoke are not rerun.'] if prevalidated else []),
        'status': 'plan_only',
    }


def _plugin_test(plugin_outdir, plugin_id, plugin_test):
    registry = PluginRegistry(root=plugin_outdir)
    report = {'loaded': True, 'errors': registry.errors,
              'tools': sorted(name for name in registry.tools if name.startswith(f'plugin.{plugin_id}.'))}
    if not report['tools']:
        report['ok'] = False
        report['error'] = 'generated plugin did not register any tools'
        return report
    if not plugin_test:
        report['ok'] = True
        report['executed'] = False
        return report
    tool_name = f"plugin.{plugin_id}.{plugin_test['tool']}"
    try:
        result = registry.execute(tool_name, plugin_test.get('arguments') or {})['result']
    except Exception as exc:
        report['ok'] = False
        report['error'] = str(exc)[:800]
        report['executed'] = True
        return report
    report['executed'] = True
    report['tool'] = tool_name
    report['content_mode'] = result.get('content_mode')
    report['status'] = result.get('status')
    report['evidence_class'] = result.get('evidence_class')
    report['environment'] = result.get('environment')
    report['artifacts'] = result.get('artifacts')
    report['hint_only'] = result.get('hint_only')
    report['provenance'] = result.get('provenance')
    report['summary'] = str(result.get('summary') or '')[:300]
    report['ok'] = bool(result.get('ok')) and bool(result.get('hint_only'))
    if not report['ok']:
        report['error'] = 'plugin test result was not ok/hint_only'
    return report


def execute_onboarding(recipe, base_dir=None, approve_dynamic=False):
    """Execute an approved plan. The caller is responsible for obtaining approval."""
    plan = build_plan(recipe, base_dir)
    entry, _ = resolve_entry(recipe)
    adapter_spec = resolve_adapter_spec(recipe, base_dir)
    report = {'plan': plan, 'status': 'running'}
    preflight_results = []
    for command in plan['preflight']:
        result = tool_validation._run(command, Path.cwd(), recipe.get('timeout', 180), shell=True)
        preflight_results.append({'command': command, **result})
        if result.get('returncode') != 0:
            report['preflight'] = preflight_results
            report['status'] = 'preflight_failed'
            return report
    if preflight_results:
        report['preflight'] = preflight_results
    prevalidated = _prevalidated_evidence(recipe, base_dir, entry)
    if prevalidated:
        validation = {'status': 'prevalidated', 'tool': entry['id'],
                      'evidence_report': prevalidated['report'],
                      'evidence_status': prevalidated['status'],
                      'approve_clone': False, 'approve_run': False,
                      'note': 'reused external sandbox validation evidence; no clone/setup/smoke rerun'}
    else:
        validation = tool_validation.validate_candidate(
            entry, sandbox_root=Path(recipe.get('sandbox_root') or DEFAULT_SANDBOX),
            commit=recipe.get('commit'), setup_command=recipe.get('setup_command'),
            smoke_command=recipe.get('smoke_command'), approve_clone=True,
            approve_run=bool(recipe.get('setup_command') or recipe.get('smoke_command')),
            approve_dynamic=approve_dynamic, timeout=recipe.get('timeout', 180),
            depth=recipe.get('depth'), reuse_clone=bool(recipe.get('reuse_clone')))
    report['validation'] = validation
    if validation.get('status') not in {'smoke_passed', 'cloned_unvalidated', 'prevalidated'}:
        report['status'] = 'validation_' + str(validation.get('status', 'failed'))
        return report

    plugin_outdir = Path(plan['plugin_outdir'])
    scaffold = plugin_scaffold.scaffold(adapter_spec, plugin_outdir, approve_write=True)
    report['scaffold'] = scaffold
    if scaffold.get('status') != 'created':
        report['status'] = 'scaffold_' + str(scaffold.get('status', 'failed'))
        return report

    plugin_test = _plugin_test(plugin_outdir, entry['id'], recipe.get('plugin_test'))
    report['plugin_test'] = plugin_test
    if not plugin_test.get('ok'):
        report['status'] = 'plugin_test_failed'
        return report

    if recipe.get('promote'):
        promote_root = Path(recipe.get('promote_root') or DEFAULT_PROMOTE_ROOT)
        target = promote_root / entry['id']
        if target.exists() and any(target.iterdir()):
            report['status'] = 'promote_refused_existing'
            report['promote_error'] = f'target is not empty: {target}'
            return report
        promote_root.mkdir(parents=True, exist_ok=True)
        shutil.copytree(plugin_outdir / entry['id'], target)
        promoted_registry = PluginRegistry(root=promote_root)
        report['promote'] = {
            'target': str(target),
            'tools': sorted(name for name in promoted_registry.tools
                            if name.startswith(f'plugin.{entry["id"]}.')),
            'errors': promoted_registry.errors,
        }
        report['status'] = 'promoted'
    else:
        report['status'] = 'ready_for_review'
    return report


def confirm_and_execute(recipe, base_dir=None, approve=False, interactive=None,
                        approve_dynamic=False, input_fn=input, print_fn=print):
    """Plan, optionally ask one y/N confirmation, then execute."""
    plan = build_plan(recipe, base_dir)
    if not approve:
        if interactive is None:
            interactive = bool(getattr(sys.stdin, 'isatty', lambda: False)())
        if interactive:
            print_fn('Candidate: %s -> %s' % (plan['tool']['id'], plan['tool']['repo']))
            print_fn('Sandbox: ' + plan['sandbox'])
            print_fn('Plugin out: ' + plan['plugin_outdir'])
            print_fn('Plugin test: ' + json.dumps(plan['plugin_test'], ensure_ascii=False))
            if plan['promote']:
                print_fn('Promote to: ' + str(plan['promote_target']))
            answer = input_fn('Proceed with onboarding? [y/N] ')
            if str(answer).strip().lower() not in {'y', 'yes'}:
                return {'status': 'plan_only', 'approved': False, 'plan': plan}
        else:
            return {'status': 'plan_only', 'approved': False, 'plan': plan}
    report = execute_onboarding(recipe, base_dir, approve_dynamic=approve_dynamic)
    report['approved'] = True
    return report

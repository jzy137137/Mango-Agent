"""Tool discovery -> validation -> onboarding pipeline (approval-gated).

The pipeline orchestrates the existing *manual* steps without bypassing any of
their safety checks:

    search (offline index / explicit online search)
      -> candidate selection
      -> sandbox validation plan (or approved clone/smoke, or prevalidated report)
      -> onboarding recipe + plan
      -> optional approved onboarding (scaffold / plugin test / promote)

Default behaviour is plan-only and never clones, runs commands, writes plugins or
modifies the index. Explicit approval flags are required for each side effect:

    --approve-clone   allow validation to git clone the candidate
    --approve-run     allow the human-supplied setup/smoke command to run
    --approve-onboard allow scaffold/plugin-test/promote after a passed validation
    --approve-dynamic separate approval for tools whose safety mentions dynamic

Existing-index duplicates are reported and stop the pipeline by default; use
``allow_indexed=True`` only to preview an already-indexed candidate's plan.
"""
from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'tool-pipeline/1'


class PipelineError(ValueError):
    pass


def _slug(value):
    text = str(value or '').strip().lower()
    text = text.rsplit('/', 1)[-1]
    text = re.sub(r'\.git$', '', text)
    text = re.sub(r'[^a-z0-9._-]+', '-', text).strip('-')
    return text or 'candidate'


def candidates_from_search(result):
    """Flatten offline/online/cards candidates from a toolsearch result."""
    seen = {}

    def add(item, source):
        if not isinstance(item, dict):
            return
        name = item.get('name') or item.get('title') or item.get('repo') or item.get('url')
        repo = item.get('repo') or item.get('url')
        cid = item.get('id') or _slug(name or repo)
        if cid in seen:
            return
        entry = dict(item)
        entry.setdefault('id', cid)
        entry.setdefault('name', name or cid)
        if repo:
            entry.setdefault('repo', repo)
        entry['_candidate_source'] = source
        seen[cid] = entry

    for item in result.get('candidates') or []:
        add(item, 'offline_index')
    online = result.get('online') or {}
    for key in ('new_candidates', 'candidates'):
        for item in online.get(key) or []:
            add(item, 'online_' + key)
    for item in result.get('cards') or []:
        add(item, 'cards')
    return [normalize_candidate(item) for item in seen.values()]


def normalize_candidate(entry):
    """Return an entry usable by validation/index lookup."""
    if not isinstance(entry, dict):
        raise PipelineError('candidate must be a JSON object')
    out = dict(entry)
    name = out.get('name') or out.get('title') or out.get('repo') or out.get('url')
    raw_id = out.get('id')
    if not raw_id:
        raw_id = _slug(name)
    # Candidate ids from online search can look like "github:owner/repo" or
    # "web:<hash>"; those are not valid path components for a sandbox/plugin.
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', str(raw_id).lower()):
        safe = _slug(name or out.get('repo') or raw_id)
        out.setdefault('raw_id', raw_id)
        out['id'] = safe
    else:
        out['id'] = str(raw_id).lower()
    out.setdefault('name', name or out['id'])
    if out.get('repo') is None and out.get('url'):
        out['repo'] = out['url']
    out.setdefault('safety', 'static_only')
    return out


def select_candidate(candidates, tool_id=None):
    """Pick one candidate by id or name; None + candidates when ambiguous."""
    candidates = [normalize_candidate(c) for c in candidates]
    if not candidates:
        return None, []
    if not tool_id:
        if len(candidates) == 1:
            return candidates[0], candidates
        return None, candidates
    wanted = str(tool_id).strip().lower()
    by_id = [c for c in candidates if str(c['id']).lower() == wanted]
    if by_id:
        return by_id[0], candidates
    by_name = [c for c in candidates
               if str(c.get('name') or '').lower() == wanted
               or str(c.get('name') or '').lower().endswith('/' + wanted)]
    if by_name:
        return by_name[0], candidates
    return None, candidates


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return path


def _default_search(args):
    """Run the existing toolsearch CLI in-process (prints its own summary)."""
    import toolsearch_cli
    out = Path(args['out_dir']) / 'search'
    ns = SimpleNamespace(
        query=args['query'], limit=int(args.get('limit', 8)),
        capability=args.get('capability'), online=bool(args.get('online')),
        max_queries=int(args.get('max_queries', 1)),
        sources=args.get('sources', 'github,web'), cards=int(args.get('cards', 0)),
        no_cache=bool(args.get('no_cache')), config=args.get('config'),
        offline=bool(args.get('offline', False)), local_model=False, out=str(out))
    return toolsearch_cli.run(ns)


def _find_in_validation_report(path, cid):
    data = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if data.get('schema') != 'tool-search-validation/1':
        raise PipelineError('validation report schema must be tool-search-validation/1')
    for cand in data.get('candidates') or []:
        if str(cand.get('id')) == str(cid):
            return data, cand
    raise PipelineError(f'candidate {cid!r} not found in validation report')


def _summary(report):
    stages = report.get('stages') or []
    return {'status': report.get('status'), 'modified': report.get('modified'),
            'candidate': (report.get('candidate') or {}).get('id'),
            'stages': [{'stage': s.get('stage'), 'status': s.get('status')} for s in stages],
            'next_action': report.get('next_action')}


def run_pipeline(args, *, search_fn=None, validate_fn=None, plan_fn=None,
                 execute_fn=None, out_dir=None):
    """Run one approval-gated pipeline pass.

    ``args`` is a dict of CLI-like options. Callback hooks exist for tests; the
    defaults are the real existing toolsearch/validation/onboarding functions.
    """
    from agent_layer import tool_onboarding, tool_validation

    search_fn = search_fn or _default_search
    validate_fn = validate_fn or tool_validation.validate_candidate
    plan_fn = plan_fn or tool_onboarding.build_plan
    execute_fn = execute_fn or tool_onboarding.execute_onboarding

    if out_dir is None:
        out_dir = args.get('out_dir') or (ROOT / 'runs' /
            ('tool-pipeline-' + time.strftime('%Y%m%d-%H%M%S')))
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = {
        'schema': SCHEMA,
        'created_at': time.strftime('%Y-%m-%d %H:%M:%S'),
        'candidate': None,
        'stages': [],
        'approvals': {
            'approve_clone': bool(args.get('approve_clone')),
            'approve_run': bool(args.get('approve_run')),
            'approve_onboard': bool(args.get('approve_onboard')),
            'approve_dynamic': bool(args.get('approve_dynamic')),
        },
        'status': 'running',
        'modified': False,
        'next_action': '',
    }
    report_path = Path(args.get('record') or (out_dir / 'pipeline.json'))
    report['out_dir'] = str(out_dir)

    def add_stage(name, status, **detail):
        stage = {'stage': name, 'status': status, **detail}
        report['stages'].append(stage)
        _write_json(report_path, report)
        return stage

    def finish(status, next_action='', modified=None):
        report['status'] = status
        report['next_action'] = next_action
        if modified is not None:
            report['modified'] = bool(modified)
        _write_json(report_path, report)
        return report

    # ---- stage 1: search / load candidate ---------------------------------
    search_result = None
    candidates = []
    if args.get('search_json'):
        search_result = json.loads(Path(args['search_json']).read_text(encoding='utf-8-sig'))
        candidates = candidates_from_search(search_result)
        add_stage('search', 'loaded', source=str(args['search_json']),
                  candidates_n=len(candidates))
    elif args.get('candidate_json'):
        data = json.loads(Path(args['candidate_json']).read_text(encoding='utf-8-sig'))
        if isinstance(data.get('candidates'), list):
            candidates = data['candidates']
        else:
            candidates = [data]
        candidates = [normalize_candidate(c) for c in candidates]
        add_stage('search', 'skipped_candidate_json', candidates_n=len(candidates))
    else:
        if not args.get('query'):
            return finish('invalid_arguments', '需要 --query、--search-json 或 --candidate-json')
        try:
            search_result = search_fn(args)
        except Exception as exc:  # noqa: BLE001 - report any search failure
            add_stage('search', 'failed', error=str(exc)[:800])
            return finish('search_failed', '检查 toolsearch/网络/配置')
        candidates = candidates_from_search(search_result)
        _write_json(out_dir / 'search-result.json', search_result)
        _write_json(out_dir / 'candidates.json', candidates)
        add_stage('search', 'ok', source='toolsearch', online=bool(args.get('online')),
                  candidates_n=len(candidates),
                  candidate_ids=[c['id'] for c in candidates[:20]])

    # ---- stage 2: select candidate ----------------------------------------
    candidate, candidates = select_candidate(candidates, args.get('tool_id'))
    if candidate is None:
        ids = [c['id'] for c in candidates]
        add_stage('select', 'needs_candidate_selection', candidate_ids=ids)
        return finish('needs_candidate_selection',
                      '请用 --tool-id 指定候选；候选：' + ', '.join(ids[:20]))
    report['candidate'] = {k: candidate.get(k) for k in
                           ('id', 'name', 'repo', 'license', 'safety', '_candidate_source')
                           if k in candidate}
    _write_json(out_dir / 'candidate.json', candidate)
    add_stage('select', 'ok', candidate_id=candidate['id'])

    # ---- stage 3: validation ----------------------------------------------
    index = tool_validation.load_index()
    indexed = candidate['id'] in index
    if indexed and not args.get('allow_indexed'):
        add_stage('select', 'already_indexed', candidate_id=candidate['id'])
        return finish('already_indexed',
                      f'{candidate["id"]} 已在索引中，不重复接入；如只预览计划可加 --allow-indexed')
    if indexed:
        report['candidate']['already_indexed'] = True

    entry = index.get(candidate['id']) or candidate
    sandbox_root = args.get('sandbox_root') or None
    commit = args.get('commit') or candidate.get('commit')
    setup_command = args.get('setup_command')
    smoke_command = args.get('smoke_command')
    depth = args.get('depth')
    validation = None
    prevalidated = None
    if args.get('validation_report'):
        try:
            report_data, cand = _find_in_validation_report(args['validation_report'], candidate['id'])
        except (OSError, ValueError, PipelineError) as exc:
            add_stage('validate', 'invalid_validation_report', error=str(exc)[:800])
            return finish('invalid_validation_report', '检查 --validation-report')
        if cand.get('status') != 'smoke_passed':
            add_stage('validate', 'prevalidated_not_passed', candidate_status=cand.get('status'))
            return finish('prevalidated_not_passed', '候选验证报告不是 smoke_passed')
        prevalidated = {'report': str(Path(args['validation_report'])), 'tool': candidate['id']}
        validation = {'status': 'prevalidated', 'tool': candidate['id'],
                      'evidence_report': prevalidated['report'],
                      'evidence_status': 'smoke_passed'}
        add_stage('validate', 'prevalidated', report=prevalidated['report'])
    else:
        try:
            plan = tool_validation.plan_validation(
                entry, sandbox_root=sandbox_root, commit=commit,
                setup_command=setup_command, smoke_command=smoke_command, depth=depth)
        except Exception as exc:  # noqa: BLE001
            add_stage('validate', 'plan_failed', error=str(exc)[:800])
            return finish('validation_plan_failed', '检查候选条目')
        _write_json(out_dir / 'validation-plan.json', plan)
        if not args.get('approve_clone') and not args.get('reuse_clone'):
            add_stage('validate', 'plan_only', plan=plan)
            return finish('validation_plan_only',
                          '需要人工 --approve-clone（+ --approve-run 若需执行 setup/smoke）'
                          ' 或提供 --validation-report')
        try:
            validation = validate_fn(
                entry, sandbox_root=sandbox_root, commit=commit,
                setup_command=setup_command, smoke_command=smoke_command,
                approve_clone=bool(args.get('approve_clone')),
                approve_run=bool(args.get('approve_run')),
                approve_dynamic=bool(args.get('approve_dynamic')),
                timeout=int(args.get('timeout') or 180), depth=depth,
                reuse_clone=bool(args.get('reuse_clone')))
        except Exception as exc:  # noqa: BLE001
            add_stage('validate', 'failed', error=str(exc)[:800])
            return finish('validation_failed', '检查验证环境/网络/命令')
        _write_json(out_dir / 'validation.json', validation)
        status = validation.get('status')
        add_stage('validate', status, report=str(out_dir / 'validation.json'))
        if status not in ('smoke_passed', 'prevalidated'):
            return finish('validation_' + str(status),
                          '验证未通过，停止；需人工检查验证报告后再继续')

    _write_json(out_dir / 'validation-result.json',
                validation or {'status': 'prevalidated', 'evidence': prevalidated})

    # ---- stage 4: onboarding recipe + plan --------------------------------
    recipe = None
    base_dir = None
    try:
        if args.get('recipe'):
            recipe_path = Path(args['recipe']).resolve()
            recipe = json.loads(recipe_path.read_text(encoding='utf-8-sig'))
            base_dir = recipe_path.parent
        elif args.get('adapter_spec'):
            recipe = {
                'tool': entry,
                'sandbox_root': sandbox_root or None,
                'commit': commit,
                'smoke_command': smoke_command,
                'setup_command': setup_command,
                'adapter_spec': str(Path(args['adapter_spec']).resolve()),
                'promote': bool(args.get('promote')),
                'reuse_clone': bool(args.get('reuse_clone')),
            }
            if prevalidated:
                recipe['prevalidated'] = prevalidated
            if args.get('plugin_test_tool'):
                recipe['plugin_test'] = {
                    'tool': args['plugin_test_tool'],
                    'arguments': json.loads(args.get('plugin_test_args') or '{}'),
                }
            base_dir = Path.cwd()
        else:
            default_recipe = ROOT / 'recipes' / f'{candidate["id"]}.json'
            if default_recipe.is_file():
                recipe = json.loads(default_recipe.read_text(encoding='utf-8-sig'))
                base_dir = default_recipe.parent
    except (OSError, ValueError) as exc:
        add_stage('onboard', 'invalid_recipe', error=str(exc)[:800])
        return finish('invalid_recipe', '检查 --recipe/--adapter-spec/--plugin-test-args')
    if recipe is None:
        add_stage('onboard', 'blocked_missing_adapter_spec')
        return finish('blocked_missing_adapter_spec',
                      '验证通过/已预验证；还需人工提供 --recipe 或 --adapter-spec'
                      '（插件适配器需要人定义工具协议）')
    _write_json(out_dir / 'recipe.json', recipe)
    try:
        plan = plan_fn(recipe, base_dir=base_dir)
    except Exception as exc:  # noqa: BLE001
        add_stage('onboard', 'plan_failed', error=str(exc)[:800])
        return finish('onboarding_plan_failed', '检查 recipe/adapter_spec/plugin_test')
    _write_json(out_dir / 'onboarding-plan.json', plan)
    add_stage('onboard', 'plan_only', plan_path=str(out_dir / 'onboarding-plan.json'),
              dynamic=plan.get('dynamic'), indexed=plan.get('indexed'),
              promote=plan.get('promote'), target=plan.get('promote_target'))
    if not args.get('approve_onboard'):
        return finish('onboarding_plan_only',
                      '人工审阅 onboarding-plan.json 后加 --approve-onboard 执行；'
                      '默认不会写插件/改索引')
    try:
        result = execute_fn(recipe, base_dir=base_dir,
                            approve_dynamic=bool(args.get('approve_dynamic')))
    except Exception as exc:  # noqa: BLE001
        add_stage('onboard', 'execute_failed', error=str(exc)[:800])
        return finish('onboarding_execute_failed', '检查执行错误并人工处理')
    result['approved'] = True
    _write_json(out_dir / 'onboarding-result.json', result)
    status = result.get('status') or 'unknown'
    modified = status in ('promoted', 'ready_for_review')
    add_stage('onboard', status, result_path=str(out_dir / 'onboarding-result.json'))
    next_action = ('已接入；重新加载工具/索引并跑回归' if modified
                   else 'onboarding 未成功完成；查看 onboarding-result.json')
    return finish(status, next_action, modified=modified)


def build_parser():
    p = argparse.ArgumentParser(
        description='Approval-gated tool pipeline: search -> validate -> onboard (plan only by default).')
    p.add_argument('--query', help='toolsearch query')
    p.add_argument('--search-json', help='reuse a saved toolsearch result JSON')
    p.add_argument('--candidate-json', help='use one candidate JSON directly')
    p.add_argument('--tool-id', help='candidate id (required when the search returns multiple)')
    p.add_argument('--limit', type=int, default=8)
    p.add_argument('--capability')
    p.add_argument('--online', action='store_true', help='allow online toolsearch (cost)')
    p.add_argument('--max-queries', type=int, default=1)
    p.add_argument('--sources', default='github,web')
    p.add_argument('--cards', type=int, default=0)
    p.add_argument('--no-cache', action='store_true')
    p.add_argument('--config')
    p.add_argument('--offline', action='store_true',
                   help='force offline toolsearch (default: offline index; --online enables online)')
    p.add_argument('--allow-indexed', action='store_true',
                   help='preview an already-indexed candidate (no duplicate onboarding by default)')
    p.add_argument('--validation-report', help='reuse a smoke_passed tool-search-validation/1 report')
    p.add_argument('--recipe', help='existing onboarding recipe JSON')
    p.add_argument('--adapter-spec', help='plugin adapter spec (requires recipe generation)')
    p.add_argument('--sandbox-root')
    p.add_argument('--commit')
    p.add_argument('--setup-command')
    p.add_argument('--smoke-command')
    p.add_argument('--depth', type=int)
    p.add_argument('--timeout', type=int, default=180)
    p.add_argument('--plugin-test-tool')
    p.add_argument('--plugin-test-args')
    p.add_argument('--promote', action='store_true')
    p.add_argument('--approve-clone', action='store_true')
    p.add_argument('--approve-run', action='store_true')
    p.add_argument('--approve-onboard', action='store_true')
    p.add_argument('--approve-dynamic', action='store_true')
    p.add_argument('--out-dir')
    p.add_argument('--record')
    return p


def main(argv=None):
    args = vars(build_parser().parse_args(argv))
    report = run_pipeline(args)
    print(json.dumps(_summary(report), ensure_ascii=False, indent=2))
    return 0 if report.get('status') not in {
        'search_failed', 'invalid_arguments', 'invalid_validation_report',
        'validation_failed', 'onboarding_plan_failed', 'onboarding_execute_failed'} else 1

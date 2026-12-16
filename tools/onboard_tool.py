"""One-command external tool onboarding.

Examples:
    python tools/onboard_tool.py --recipe recipes/demo.json
    python tools/onboard_tool.py --recipe recipes/demo.json --approve --json
    python tools/onboard_tool.py --tool-id binwalk --repo ... --commit ... \
        --adapter-spec ... --smoke-command "binwalk --help" --approve
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_layer import tool_onboarding  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='One-command external tool onboarding (plan -> confirm -> validate -> scaffold -> test -> promote).')
    parser.add_argument('--recipe', help='JSON onboarding recipe')
    parser.add_argument('--tool-id')
    parser.add_argument('--repo')
    parser.add_argument('--name')
    parser.add_argument('--description')
    parser.add_argument('--license')
    parser.add_argument('--safety')
    parser.add_argument('--commit')
    parser.add_argument('--depth', type=int)
    parser.add_argument('--reuse-clone', action='store_true')
    parser.add_argument('--setup-command')
    parser.add_argument('--smoke-command')
    parser.add_argument('--timeout', type=int)
    parser.add_argument('--adapter-spec', help='Plugin adapter JSON path')
    parser.add_argument('--sandbox-root')
    parser.add_argument('--plugin-outdir')
    parser.add_argument('--plugin-test-tool')
    parser.add_argument('--plugin-test-args', help='JSON object for plugin test arguments')
    parser.add_argument('--promote', action='store_true')
    parser.add_argument('--promote-root')
    parser.add_argument('--approve', action='store_true', help='The one confirmation: execute the displayed plan')
    parser.add_argument('--approve-dynamic', action='store_true',
                        help='Separate approval for dynamic tools (still use VM/container)')
    parser.add_argument('--interactive', action='store_true',
                        help='Force a y/N prompt when --approve is not supplied')
    parser.add_argument('--report', help='Write JSON report to this path')
    parser.add_argument('--json', action='store_true', help='Emit machine-readable JSON only')
    args = parser.parse_args()

    recipe = {}
    recipe_path = None
    if args.recipe:
        recipe_path = Path(args.recipe).resolve()
        recipe = json.loads(recipe_path.read_text(encoding='utf-8-sig'))
    base_dir = recipe_path.parent if recipe_path else Path.cwd()
    overrides = {
        'commit': args.commit, 'depth': args.depth, 'setup_command': args.setup_command,
        'smoke_command': args.smoke_command, 'timeout': args.timeout,
        'adapter_spec': args.adapter_spec, 'sandbox_root': args.sandbox_root,
        'plugin_outdir': args.plugin_outdir, 'promote_root': args.promote_root,
    }
    for key, value in overrides.items():
        if value is not None:
            recipe[key] = value
    if args.adapter_spec and not Path(args.adapter_spec).is_absolute():
        recipe['adapter_spec'] = str((Path.cwd() / args.adapter_spec).resolve())
    if args.reuse_clone:
        recipe['reuse_clone'] = True
    if args.promote:
        recipe['promote'] = True
    inline_fields = (args.repo, args.name, args.description, args.license, args.safety)
    if args.tool_id and not any(inline_fields):
        recipe['tool'] = args.tool_id
    elif args.tool_id or any(inline_fields):
        existing = recipe.get('tool')
        inline = dict(existing) if isinstance(existing, dict) else {}
        if args.tool_id:
            inline['id'] = args.tool_id
        if args.repo:
            inline['repo'] = args.repo
        if args.name:
            inline['name'] = args.name
        if args.description:
            inline['description'] = args.description
        if args.license:
            inline['license'] = args.license
        if args.safety:
            inline['safety'] = args.safety
        if inline:
            recipe['tool'] = inline
    if args.plugin_test_tool:
        args_json = {}
        if args.plugin_test_args:
            args_json = json.loads(args.plugin_test_args)
        recipe['plugin_test'] = {'tool': args.plugin_test_tool, 'arguments': args_json}

    try:
        plan = tool_onboarding.build_plan(recipe, base_dir=base_dir)
    except Exception as exc:
        print(json.dumps({'status': 'invalid_recipe', 'error': str(exc)}, ensure_ascii=False, indent=2))
        return 2
    if not args.json:
        print('Onboarding plan:')
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    approved = args.approve
    if not approved:
        interactive = args.interactive or bool(getattr(sys.stdin, 'isatty', lambda: False)())
        if interactive:
            answer = input('Proceed with onboarding? [y/N] ')
            approved = answer.strip().lower() in {'y', 'yes'}
        if not approved:
            result = {'status': 'plan_only', 'approved': False, 'plan': plan}
            if args.report:
                tool_onboarding_path = Path(args.report)
                tool_onboarding_path.parent.mkdir(parents=True, exist_ok=True)
                tool_onboarding_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
            if args.json or not (args.interactive or bool(getattr(sys.stdin, 'isatty', lambda: False)())):
                print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
    result = tool_onboarding.execute_onboarding(
        recipe, base_dir=base_dir, approve_dynamic=args.approve_dynamic)
    result['approved'] = True
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print('Onboarding result:')
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get('status') in {'ready_for_review', 'promoted'} else 1


if __name__ == '__main__':
    raise SystemExit(main())

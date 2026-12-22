"""Plan or perform controlled validation of a candidate external tool.

Default behaviour is a dry-run plan. Cloning requires --approve-clone; running
human-supplied setup/smoke commands requires --approve-run. No command is
generated from the README or from untrusted tool descriptions.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_layer import tool_validation  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='Controlled candidate-tool validation.')
    parser.add_argument('--tool-id', help='Index id, e.g. binwalk (required unless --candidate-json is given)')
    parser.add_argument('--candidate-json',
                        help='Toolsearch candidate card JSON (new candidate not yet in the curated index)')
    parser.add_argument('--commit', help='Commit/tag to pin after cloning')
    parser.add_argument('--setup-command', help='Human-supplied setup command (requires --approve-run)')
    parser.add_argument('--smoke-command', help='Human-supplied smoke command (requires --approve-run)')
    parser.add_argument('--sandbox-root', help='Root folder for validation sandboxes')
    parser.add_argument('--report', help='Write JSON report to this path')
    parser.add_argument('--approve-clone', action='store_true', help='Explicitly allow git clone')
    parser.add_argument('--reuse-clone', action='store_true',
                        help='Reuse an existing pinned sandbox (no new clone)')
    parser.add_argument('--approve-run', action='store_true', help='Explicitly allow setup/smoke commands')
    parser.add_argument('--approve-dynamic', action='store_true',
                        help='Explicitly allow dynamic tools (still use VM/container)')
    parser.add_argument('--depth', type=int, help='Shallow clone depth (optional)')
    parser.add_argument('--timeout', type=int, default=180)
    args = parser.parse_args()

    if args.candidate_json:
        if args.tool_id:
            print('use either --tool-id or --candidate-json; the card carries its own id')
            return 2
        try:
            entry = tool_validation.load_candidate(args.candidate_json)
        except (OSError, ValueError) as exc:
            print(f'invalid candidate json: {exc}')
            return 2
    else:
        if not args.tool_id:
            print('--tool-id or --candidate-json is required')
            return 2
        tools = tool_validation.load_index()
        if args.tool_id not in tools:
            print(f'unknown tool id: {args.tool_id}')
            return 2
        entry = tools[args.tool_id]
    report = tool_validation.validate_candidate(
        entry, sandbox_root=args.sandbox_root, commit=args.commit,
        setup_command=args.setup_command, smoke_command=args.smoke_command,
        approve_clone=args.approve_clone, approve_run=args.approve_run,
        approve_dynamic=args.approve_dynamic, timeout=args.timeout,
        depth=args.depth, reuse_clone=args.reuse_clone)
    if args.report:
        tool_validation.write_report(report, args.report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report.get('status') in {'clone_failed', 'checkout_failed', 'setup_failed',
                                'smoke_failed', 'refused_dynamic',
                                'refused_existing_sandbox'}:
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

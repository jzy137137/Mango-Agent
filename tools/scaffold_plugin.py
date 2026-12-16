"""Dry-run or write a generated plugin scaffold from a JSON spec."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_layer import plugin_scaffold  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='Generate a reviewable plugin scaffold.')
    parser.add_argument('--spec', required=True, help='JSON spec describing the adapter')
    parser.add_argument('--outdir', default=str(ROOT / 'plugins'))
    parser.add_argument('--approve-write', action='store_true',
                        help='Explicitly allow writing plugin files')
    parser.add_argument('--report', help='Write JSON report to this path')
    args = parser.parse_args()
    spec = json.loads(Path(args.spec).read_text(encoding='utf-8-sig'))
    report = plugin_scaffold.scaffold(spec, args.outdir, approve_write=args.approve_write)
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get('status') in {'plan_only', 'created'} else 1


if __name__ == '__main__':
    raise SystemExit(main())

"""Compare Agent runs, e.g. detail vs complete tool modes."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_layer import run_compare  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='Summarize/compare Agent run directories.')
    parser.add_argument('--run', action='append', required=True,
                        help='LABEL=RUN_DIR (repeatable)')
    parser.add_argument('--report', help='Write JSON comparison report')
    args = parser.parse_args()
    named = []
    for item in args.run:
        if '=' not in item:
            print(f'expected LABEL=RUN_DIR, got: {item}')
            return 2
        label, directory = item.split('=', 1)
        named.append((label, directory))
    comparison = run_compare.compare_runs(named)
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(comparison, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(comparison, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

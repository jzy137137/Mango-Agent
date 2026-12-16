"""Check whether fwmap m2 callsite addresses resolve to the same IDA functions."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agent  # noqa: E402
from agent_layer import fwmap_alignment  # noqa: E402
from plugin_system import PluginRegistry  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='Compare fwmap endpoint addresses with current IDA functions.')
    parser.add_argument('--binary', help='Target binary; default: current IDA binary')
    parser.add_argument('--limit', type=int, default=25)
    parser.add_argument('--report', help='Write JSON report')
    args = parser.parse_args()
    config = json.loads((ROOT / 'config.json').read_text(encoding='utf-8-sig'))
    ida = agent.IDA(config)
    metadata = ida.metadata()
    binary = args.binary or (metadata or {}).get('path')
    if not binary:
        print(json.dumps({'error': 'no binary and no current IDA binary'}, ensure_ascii=False))
        return 2
    report = fwmap_alignment.check_current_ida(binary, PluginRegistry(), ida, limit=args.limit)
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get('alignment') in {'aligned', 'partial', 'unverified'} else 1


if __name__ == '__main__':
    raise SystemExit(main())

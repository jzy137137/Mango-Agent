"""Hybrid Discovery: local 7B extracts facts, online strong model composes.

Only the adapter composition is online, with an explicit token/call budget.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from mango.dynamic.adapter_composer import AdapterComposer
from mango.dynamic.discovery_agent import DiscoveryWorkspace
from mango.dynamic.online_client import OnlineChatClient


def online_compose(staged_result: dict, workspace: DiscoveryWorkspace,
                   online_config: dict, *, max_calls=2,
                   max_total_tokens=8000) -> dict:
    client = OnlineChatClient(online_config, max_calls=max_calls,
                              max_total_tokens=max_total_tokens)
    composer = AdapterComposer(online_config, workspace, chat=client)
    result = composer.compose(staged_result)
    result["online_usage"] = client.usage_summary()
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.hybrid-deepseek.json")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--staged-result", required=True)
    parser.add_argument("--result", default="")
    parser.add_argument("--max-calls", type=int, default=2)
    parser.add_argument("--max-total-tokens", type=int, default=8000)
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    staged = json.loads(Path(args.staged_result).read_text(encoding="utf-8-sig"))
    result = online_compose(staged, DiscoveryWorkspace(args.workspace), config,
                            max_calls=args.max_calls,
                            max_total_tokens=args.max_total_tokens)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.result:
        Path(args.result).write_text(text, encoding="utf-8")
    print(text[-2000:])
    return 0 if result.get("status") == "adapter_proposed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

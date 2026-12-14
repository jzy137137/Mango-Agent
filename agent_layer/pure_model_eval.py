"""One-shot pure-model baseline: no tools, only seed decompiled code.

This is a baseline for comparing the agent's tool loop with a model-only
judgment. It still uses IDA to fetch the seed function body; the model itself
receives no tool protocol and cannot request additional evidence.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def parse_reply(text):
    """Best-effort extraction of a JSON object from a model reply."""
    if isinstance(text, dict):
        return text
    raw = str(text or '')
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        pass
    start = raw.find('{')
    end = raw.rfind('}')
    if start >= 0 and end > start:
        try:
            return json.loads(raw[start:end + 1])
        except (TypeError, ValueError):
            pass
    return {'status': 'unparsed', 'summary': raw[:1000], 'evidence': []}


def summarize(results):
    summary = {}
    for result in results:
        label = result.get('label') or 'unknown'
        bucket = summary.setdefault(label, {'runs': 0, 'supported': 0,
                                            'insufficient': 0, 'contradicted': 0,
                                            'unparsed': 0, 'seconds': 0.0,
                                            'setup_seconds': 0.0})
        bucket['runs'] += 1
        status = result.get('status')
        if status in {'supported', 'insufficient_evidence', 'contradicted'}:
            bucket[{'supported': 'supported', 'insufficient_evidence': 'insufficient',
                    'contradicted': 'contradicted'}[status]] += 1
        else:
            bucket['unparsed'] += 1
        bucket['seconds'] += float(result.get('seconds') or 0)
        bucket['setup_seconds'] += float(result.get('setup_seconds') or 0)
    for bucket in summary.values():
        bucket['avg_seconds'] = round(bucket['seconds'] / max(1, bucket['runs']), 1)
        bucket['avg_setup_seconds'] = round(bucket['setup_seconds'] / max(1, bucket['runs']), 1)
    return summary


def run_one(config, ida, case, timeout):
    from agent import model_request, model_settings

    setup_started = time.monotonic()
    model_settings(config)
    function = ida.execute('function_at', {'address': case['address']})
    code_result = ida.execute('decompile', {'address': case['address']})
    setup_seconds = round(time.monotonic() - setup_started, 1)
    code = code_result.get('code') if isinstance(code_result, dict) else code_result
    if not isinstance(code, str):
        raise ValueError('decompile did not return text')
    name = function.get('name') if isinstance(function, dict) else case['name']
    prompt = (
        f"函数 {name} @ {case['address']} 的代码如下。\n"
        "只根据这段代码判断是否存在 command injection（cmdi）静态风险。\n"
        "不能调用工具，不能补充代码之外的证据。\n"
        "只返回 JSON："
        '{"status":"supported|contradicted|insufficient_evidence",'
        '"summary":"中文说明","evidence":["代码内证据"],"missing_evidence":["..."]}'
        "\n\n```c\n" + code[:24000] + "\n```"
    )
    messages = [
        {'role': 'system', 'content': 'You are a read-only static analysis assistant.'},
        {'role': 'user', 'content': prompt},
    ]
    started = time.monotonic()
    reply = model_request(config, messages)
    elapsed = round(time.monotonic() - started, 1)
    parsed = parse_reply(reply)
    return {
        'case': case['name'], 'address': case['address'], 'label': case.get('label'),
        'status': parsed.get('status'),
        'summary': parsed.get('summary', ''),
        'evidence': parsed.get('evidence', []),
        'missing_evidence': parsed.get('missing_evidence', []),
        'seconds': elapsed,
        'setup_seconds': setup_seconds,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description='One-shot pure-model baseline.')
    parser.add_argument('--cases', default='data/agent-objective-4plus5.json')
    parser.add_argument('--binary')
    parser.add_argument('--output', default='runs/agent-pure-model-baseline.json')
    args = parser.parse_args(argv)
    import agent
    spec = json.loads((ROOT / args.cases).read_text(encoding='utf-8-sig'))
    binary = args.binary or spec.get('binary')
    config = agent.read_json(str(ROOT / 'config.json'))
    ida = agent.IDA(config)
    results = []
    for case in spec['cases']:
        print(f"[pure-model] {case['name']} {case['address']} ...", flush=True)
        try:
            result = run_one(config, ida, case, 600)
        except Exception as exc:
            result = {'case': case['name'], 'address': case['address'],
                      'label': case.get('label'), 'status': 'error',
                      'error': str(exc)}
        results.append(result)
        print(f"  -> {result.get('status')} seconds={result.get('seconds')}", flush=True)
    payload = {'cases': args.cases, 'binary': binary,
               'results': results, 'summary': summarize(results)}
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(payload['summary'], ensure_ascii=False, indent=2))
    print('wrote', output)


if __name__ == '__main__':
    main()

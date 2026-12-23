"""Use a local llama.cpp model to coarse-screen blind handler candidates.

No API key, no network: calls a local OpenAI-compatible llama-server (default
http://127.0.0.1:18081/v1, Qwen2.5-3B). Input is candidate metadata only
(name/address/sink types) from candidate_queue + entry_role; truth is used only
for post-hoc coverage scoring, never given to the model.

Output:
  - local model's top-K ranking (parsed robustly from JSON/free text)
  - full candidate ranking = local top-K then remaining candidates by sink_count
  - truth coverage@k for local ranking vs address order vs sink_count order
  - optional RRF combination with sink_count order
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_candidates(roles_path, role='handler'):
    data = json.loads(Path(roles_path).read_text(encoding='utf-8'))
    rows = [c for c in data.get('candidates') or [] if c.get('role') == role]
    rows.sort(key=lambda c: int(c['address'], 16))
    return rows


def build_prompt(rows, top_k=40):
    lines = [
        'You are a firmware vulnerability triage assistant.',
        'Below are candidate handler functions of an ARM httpd binary. For each: index, name, address, and dangerous sink types it (or its callees) may reach.',
        'Rank which candidates are most likely to contain an HTTP request-derived vulnerability: command injection (doSystemCmd/system/popen) or buffer overflow (strcpy/strcat/sprintf/sscanf/strncpy/memcpy) in a reachable handler.',
        'Use function names and sink types as clues; request handlers with string-copy/format sinks are typical. Do not explain.',
        'Candidates:',
    ]
    for i, c in enumerate(rows, 1):
        sinks = ','.join(c.get('sinks') or []) or '-'
        lines.append(f'{i}. {c.get("name")} {c["address"]} sinks={sinks}')
    lines.append('')
    lines.append(f'Return ONLY a JSON object: {{"top": [up to {top_k} candidate numbers, most suspicious first]}}. Numbers must be 1..{len(rows)}. No markdown, no explanation.')
    return '\n'.join(lines)


def call_local(prompt, port=18081, model='qwen2.5-3b-instruct', max_tokens=512,
               temperature=0.0, timeout=600):
    payload = {
        'model': model,
        'messages': [{'role': 'user', 'content': prompt}],
        'max_tokens': max_tokens,
        'temperature': temperature,
        'stream': False,
    }
    req = urllib.request.Request(
        f'http://127.0.0.1:{port}/v1/chat/completions',
        data=json.dumps(payload, ensure_ascii=False).encode('utf-8'),
        headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        reply = json.loads(r.read().decode('utf-8'))
    return reply, reply['choices'][0]['message']['content']


def parse_ranking(text, n, top_k):
    text = str(text or '')
    stripped = text.strip()
    if stripped.startswith('```'):
        stripped = stripped.split('\n', 1)[1].rsplit('```', 1)[0]
    obj = None
    try:
        obj = json.loads(stripped)
    except ValueError:
        m = re.search(r'\{.*\}', stripped, re.S)
        if m:
            try:
                obj = json.loads(m.group(0))
            except ValueError:
                obj = None
    values = []
    if isinstance(obj, dict):
        for key in ('top', 'ranking', 'candidates', 'order'):
            if isinstance(obj.get(key), list):
                values = obj[key]
                break
    if not values:
        numbers = re.findall(r'\d+', stripped)
        values = numbers
    parsed = []
    for v in values:
        try:
            x = int(v)
        except (TypeError, ValueError):
            continue
        if 1 <= x <= n and x not in parsed:
            parsed.append(x)
    return parsed[:top_k] if top_k else parsed


def coverage(order, truth_addrs, ks):
    out = {}
    for k in ks:
        out[k] = sum(1 for c in order[:k] if int(c['address'], 16) in truth_addrs)
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--candidates', default=str(ROOT / 'bench' / 'accuracy-blind-candidate-roles-20261223.json'))
    p.add_argument('--truth', default=str(ROOT / 'bench' / 'accuracy-truth35-rebuild4-20261223.json'))
    p.add_argument('--role', default='handler')
    p.add_argument('--port', type=int, default=18081)
    p.add_argument('--model', default='qwen2.5-3b-instruct')
    p.add_argument('--top-k', type=int, default=40)
    p.add_argument('--max-tokens', type=int, default=512)
    p.add_argument('--timeout', type=int, default=900)
    p.add_argument('--out', default=str(ROOT / 'bench' / 'accuracy-blind-local-rank-3b-20261223.json'))
    args = p.parse_args()
    rows = load_candidates(args.candidates, args.role)
    if not rows:
        raise SystemExit('no candidates')
    truth = json.loads(Path(args.truth).read_text(encoding='utf-8'))['cases']
    truth_addrs = {int(c['address'], 16) for c in truth}
    prompt = build_prompt(rows, args.top_k)
    print(f'calling local model {args.model} on {len(rows)} candidates; prompt chars {len(prompt)}', flush=True)
    reply, text = call_local(prompt, port=args.port, model=args.model,
                             max_tokens=args.max_tokens, timeout=args.timeout)
    picked = parse_ranking(text, len(rows), args.top_k)
    print('parsed top', len(picked), picked[:50], flush=True)
    # full ranking: local top-k, then remaining by sink_count (then address)
    rest = [i for i in range(1, len(rows) + 1) if i not in picked]
    rest_sorted = sorted(rest, key=lambda i: (-len(rows[i - 1].get('sinks') or []),
                                               int(rows[i - 1]['address'], 16)))
    local_full_idx = picked + rest_sorted
    local_full = [rows[i - 1] for i in local_full_idx]
    by_addr = sorted(rows, key=lambda c: int(c['address'], 16))
    by_sink = sorted(rows, key=lambda c: (-len(c.get('sinks') or []), int(c['address'], 16)))
    ks = [10, 20, 30, 40, 60, 80, 100, len(rows)]
    out = {
        'schema': 'blind-local-rank/1', 'date': '2026-12-23',
        'model': args.model, 'port': args.port, 'prompt_chars': len(prompt),
        'top_k': args.top_k, 'candidates_n': len(rows),
        'truth_in_handlers': sum(1 for c in rows if int(c['address'], 16) in truth_addrs),
        'raw_response': text,
        'parsed_top_indices': picked,
        'parsed_top_names': [rows[i - 1]['name'] for i in picked],
        'ranking_indices': local_full_idx,
        'ranking_names': [c['name'] for c in local_full],
        'coverage': {
            'local_model': coverage(local_full, truth_addrs, ks),
            'sink_count': coverage(by_sink, truth_addrs, ks),
            'address': coverage(by_addr, truth_addrs, ks),
        },
        'usage': reply.get('usage'),
        'note': 'local model ranking uses candidate name/address/sinks only; truth used only for post-hoc coverage; local Qwen2.5-3B is not DeepSeek.',
    }
    # RRF(60) combination of local ranking + sink_count ranking
    local_pos = {int(c['address'], 16): i for i, c in enumerate(local_full, 1)}
    sink_pos = {int(c['address'], 16): i for i, c in enumerate(by_sink, 1)}
    def rrf(c):
        a = int(c['address'], 16)
        return 1 / (60 + local_pos[a]) + 1 / (60 + sink_pos[a])
    rrf_order = sorted(rows, key=lambda c: (-rrf(c), int(c['address'], 16)))
    out['coverage']['rrf_local_sink'] = coverage(rrf_order, truth_addrs, ks)
    out['rrf_names'] = [c['name'] for c in rrf_order]
    outp = Path(args.out)
    outp.parent.mkdir(parents=True, exist_ok=True)
    outp.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'out': str(outp), 'parsed_top': len(picked),
                      'coverage': out['coverage'], 'usage': out['usage']},
                     ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()

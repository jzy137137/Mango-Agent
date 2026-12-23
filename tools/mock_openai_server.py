"""Deterministic mock OpenAI-compatible server for offline pipeline testing.

This is NOT a model. It only validates the plumbing (cloud-agent -> model_request
-> gate -> IDA tools -> evidence -> finish -> runner -> merge) without any API
cost. It deliberately returns `insufficient_evidence` after calling
extract_chains/entry_role/classify_source, so its "accuracy" is zero by design
and MUST NOT be reported as a model accuracy result.

Usage:
  python tools/mock_openai_server.py --port 18083
  # then use a config whose llm_base_url is http://127.0.0.1:18083/v1
"""
from __future__ import annotations

import argparse
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GOAL_RE = re.compile(r'(?:候选函数|seed\s*指定的函数)\s+(\S+)\s+(0x[0-9a-fA-F]+)')


def _decide(payload, mode='insufficient'):
    messages = payload.get('messages') or []
    user_text = ''
    for m in reversed(messages):
        if m.get('role') == 'user':
            user_text = m.get('content') or ''
            break
    try:
        packet = json.loads(user_text) if isinstance(user_text, str) else user_text
    except ValueError:
        packet = {}
    goal = str((packet.get('task') or {}).get('goal') or '')
    m = GOAL_RE.search(goal)
    if not m:
        candidate = packet.get('candidate') or {}
        name = candidate.get('function', {}).get('name') or candidate.get('name') or ''
        addr = candidate.get('function', {}).get('address') or candidate.get('address') or ''
    else:
        name, addr = m.group(1), m.group(2)
    observations = packet.get('observations') or []
    seen = {o.get('tool') for o in observations if isinstance(o, dict) and o.get('ok')}
    if addr:
        wanted = [
            ('extract_chains', {'address': addr}),
            ('entry_role', {'name': name}),
            ('classify_source', {'name': name}),
        ]
        missing = [(tool, args) for tool, args in wanted if tool not in seen]
        if missing:
            return {'action': 'tools',
                    'requests': [{'tool': tool, 'args': args,
                                  'reason': 'mock pipeline test: collect required local evidence'}
                                 for tool, args in missing]}
    if mode == 'rule':
        def _result(obs):
            r = (obs or {}).get('result')
            if isinstance(r, str):
                try:
                    r = json.loads(r)
                except ValueError:
                    return {}
            return r if isinstance(r, dict) else {}
        chain_obs = next((o for o in observations
                          if isinstance(o, dict) and o.get('tool') == 'extract_chains' and o.get('ok')), None)
        role_obs = next((o for o in observations
                         if isinstance(o, dict) and o.get('tool') == 'entry_role' and o.get('ok')), None)
        if chain_obs and role_obs:
            chain_raw = chain_obs.get('result')
            chain_count = 0
            request_ok = False
            if isinstance(chain_raw, str):
                # Observations may be JSON/truncated strings for large results.
                m = re.search(r'"count"\s*:\s*(\d+)', chain_raw)
                chain_count = int(m.group(1)) if m else 0
                request_ok = bool(re.search(r'"kind"\s*:\s*"external_input_candidate"', chain_raw))
            else:
                chains = (_result(chain_obs)).get('chains') or []
                chain_count = len(chains)
                request_ok = any(isinstance(c, dict)
                                 and (c.get('source') or {}).get('kind') == 'external_input_candidate'
                                 for c in chains)
            role_raw = role_obs.get('result')
            if isinstance(role_raw, str):
                role = 'handler' if re.search(r'"role"\s*:\s*"handler"', role_raw) else None
            else:
                role = ((_result(role_obs)).get('role') or {}).get('role')
            if chain_count > 0 and role == 'handler' and request_ok:
                cited = [{'id': chain_obs['id'],
                          'claim': 'rule mock: extract_chains returned %d chain(s)' % chain_count},
                         {'id': role_obs['id'],
                          'claim': 'rule mock: entry_role reports handler'}]
                finding = {'title': 'rule-mock: chain exists for reachable handler ' + (name or addr),
                           'address': addr, 'status': 'supported',
                           'evidence': cited,
                           'missing_evidence': ['rule-mock only; no LLM reasoning']}
                return {'action': 'finish', 'status': 'supported',
                        'summary': 'rule mock: extract_chains has a request-derived chain and entry_role is handler',
                        'evidence': cited, 'missing_evidence': ['rule-mock only; no LLM reasoning'],
                        'next_steps': [], 'findings': [finding]}
    return {
        'action': 'finish',
        'status': 'insufficient_evidence',
        'summary': 'mock API: pipeline smoke only; no real model reasoning performed',
        'evidence': [], 'missing_evidence': ['mock server does not perform model reasoning'],
        'next_steps': [], 'findings': [],
    }


class Handler(BaseHTTPRequestHandler):
    server_version = 'MockOpenAI/1.0'

    def log_message(self, fmt, *args):
        print('[mock]', fmt % args, flush=True)

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith('/v1/models'):
            self._send(200, {'object': 'list', 'data': [{'id': 'mock-model', 'object': 'model'}]})
        elif self.path.startswith('/health'):
            self._send(200, {'status': 'ok', 'mock': True})
        else:
            self._send(404, {'error': {'message': 'not found'}})

    def do_POST(self):
        if not self.path.startswith('/v1/chat/completions'):
            self._send(404, {'error': {'message': 'not found'}})
            return
        length = int(self.headers.get('Content-Length') or 0)
        try:
            payload = json.loads(self.rfile.read(length).decode('utf-8'))
        except Exception as exc:  # noqa: BLE001
            self._send(400, {'error': {'message': 'bad json: ' + str(exc)}})
            return
        decision = _decide(payload, mode=getattr(self.server, 'mode', 'insufficient'))
        content = json.dumps(decision, ensure_ascii=False)
        prompt_chars = sum(len(str(m.get('content') or '')) for m in payload.get('messages') or [])
        prompt_tokens = max(1, prompt_chars // 4)
        completion_tokens = max(1, len(content) // 4)
        reply = {
            'id': 'mock-' + str(int(time.time() * 1000)),
            'object': 'chat.completion', 'created': int(time.time()),
            'model': payload.get('model') or 'mock-model',
            'choices': [{'index': 0, 'finish_reason': 'stop',
                         'message': {'role': 'assistant', 'content': content}}],
            'usage': {'prompt_tokens': prompt_tokens,
                      'completion_tokens': completion_tokens,
                      'total_tokens': prompt_tokens + completion_tokens},
        }
        print('[mock] request -> action=%s tool_calls=%d' % (
            decision.get('action'), len(decision.get('requests') or [])), flush=True)
        self._send(200, reply)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--host', default='127.0.0.1')
    p.add_argument('--port', type=int, default=18083)
    p.add_argument('--mode', choices=['insufficient', 'rule'], default='insufficient',
                   help='insufficient = original pipeline smoke; rule = deterministic chain-rule baseline (not a model)')
    args = p.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.mode = args.mode
    print(f'mock OpenAI server on http://{args.host}:{args.port}/v1 mode={args.mode}', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()

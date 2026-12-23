"""Minimal local OpenAI-compatible server for Qwen2.5 base/4-bit + optional LoRA adapter.

Only implements POST /v1/chat/completions (and GET /v1/models) for the Agent's
model_request(). Runs single-request generation on the GPU; no batching.
"""
from __future__ import annotations

import argparse
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--model', default=r'D:\chatgpt\mango-agent\local-model\train-models\qwen2.5-3b-instruct')
    parser.add_argument('--adapter', default='')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=18082)
    parser.add_argument('--model-id', default='qwen2.5-3b-lora-pilot')
    parser.add_argument('--max-new-tokens', type=int, default=1024)
    args = parser.parse_args()
    os.environ.setdefault('HF_HOME', r'D:\chatgpt\mango-agent\local-model\hf-cache')
    os.environ.setdefault('HF_HUB_OFFLINE', '1')
    os.environ.setdefault('TRANSFORMERS_OFFLINE', '1')
    os.environ.setdefault('TOKENIZERS_PARALLELISM', 'false')

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    print('loading tokenizer...', flush=True)
    tokenizer = AutoTokenizer.from_pretrained(args.model, local_files_only=True)
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type='nf4',
                             bnb_4bit_use_double_quant=True,
                             bnb_4bit_compute_dtype=torch.bfloat16)
    print('loading model...', flush=True)
    model = AutoModelForCausalLM.from_pretrained(args.model, quantization_config=bnb,
                                                 device_map={'': 0}, torch_dtype=torch.bfloat16,
                                                 local_files_only=True, use_kernels=False)
    if args.adapter:
        from peft import PeftModel
        print('loading adapter', args.adapter, flush=True)
        model = PeftModel.from_pretrained(model, args.adapter)
    model.eval()
    model.config.use_cache = True
    lock = threading.Lock()
    print('model ready', flush=True)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, payload):
            body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.rstrip('/') in ('/v1/models', '/models'):
                self._send(200, {'object': 'list', 'data': [{'id': args.model_id, 'object': 'model'}]})
            else:
                self._send(404, {'error': 'not found'})

        def do_POST(self):
            if not self.path.rstrip('/').endswith('/v1/chat/completions') and \
                    not self.path.rstrip('/').endswith('/chat/completions'):
                self._send(404, {'error': 'not found'})
                return
            try:
                length = int(self.headers.get('Content-Length') or 0)
                payload = json.loads(self.rfile.read(length).decode('utf-8'))
                messages = payload.get('messages') or []
                max_new = int(payload.get('max_tokens') or args.max_new_tokens)
                max_new = max(1, min(max_new, args.max_new_tokens))
                text = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
                inputs = tokenizer(text, return_tensors='pt', add_special_tokens=False).to('cuda')
                started = time.time()
                with lock:
                    with torch.inference_mode():
                        output = model.generate(**inputs, max_new_tokens=max_new, do_sample=False,
                                                pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id)
                generated = output[0][inputs['input_ids'].shape[1]:]
                content = tokenizer.decode(generated, skip_special_tokens=True).strip()
                elapsed = round(time.time() - started, 2)
                print(json.dumps({'request': len(messages), 'in_tokens': inputs['input_ids'].shape[1],
                                  'out_tokens': len(generated), 'seconds': elapsed}, ensure_ascii=False),
                      flush=True)
                self._send(200, {'id': 'chatcmpl-local', 'object': 'chat.completion',
                                 'model': args.model_id,
                                 'choices': [{'index': 0, 'finish_reason': 'stop',
                                              'message': {'role': 'assistant', 'content': content}}],
                                 'usage': {'prompt_tokens': int(inputs['input_ids'].shape[1]),
                                           'completion_tokens': int(len(generated))}})
            except Exception as exc:
                print('ERROR', type(exc).__name__, str(exc)[:300], flush=True)
                self._send(500, {'error': {'message': str(exc)[:300]}})

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print('listening on http://%s:%d/v1' % (args.host, args.port), flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()

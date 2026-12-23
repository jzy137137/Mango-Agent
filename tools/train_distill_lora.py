"""QLoRA training for the teacher-distillation pilot (Qwen2.5-3B on RTX 4050 6GB).

This is a small pilot trainer, not a production hyperparameter search.
Data: bench/distill-sft-train-20261222.jsonl (messages: system/user/assistant).
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def set_env():
    os.environ.setdefault('HF_HOME', r'D:\chatgpt\mango-agent\local-model\hf-cache')
    os.environ.setdefault('HF_HUB_OFFLINE', '1')
    os.environ.setdefault('TRANSFORMERS_OFFLINE', '1')
    os.environ.setdefault('TOKENIZERS_PARALLELISM', 'false')


def load_samples(path, max_samples=0):
    samples = []
    with open(path, encoding='utf-8') as stream:
        for line in stream:
            if line.strip():
                samples.append(json.loads(line))
    if max_samples:
        samples = samples[:max_samples]
    return samples


def encode_sample(tokenizer, sample, max_seq_len):
    messages = sample['messages']
    full_text = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=False)
    prompt_text = tokenizer.apply_chat_template(messages[:-1], tokenize=False, add_generation_prompt=True)
    full_ids = tokenizer(full_text, add_special_tokens=False)['input_ids']
    prompt_ids = tokenizer(prompt_text, add_special_tokens=False)['input_ids']
    if full_ids[:len(prompt_ids)] != prompt_ids:
        raise ValueError('chat template prefix mismatch for ' + str(sample.get('id')))
    prompt_len = len(prompt_ids)
    answer_len = len(full_ids) - prompt_len
    truncated = False
    if len(full_ids) > max_seq_len:
        # Keep the system prompt head and the most recent prompt tail, then the answer.
        budget = max_seq_len - answer_len
        if budget < 64:
            return None, {'id': sample.get('id'), 'reason': 'answer longer than max_seq_len',
                          'tokens': len(full_ids)}
        head = min(len(prompt_ids), max(128, budget // 4))
        tail = max(0, budget - head)
        kept_prompt = (prompt_ids[:head] +
                       (prompt_ids[-tail:] if tail else []))
        full_ids = kept_prompt + full_ids[prompt_len:]
        prompt_ids = kept_prompt
        prompt_len = len(prompt_ids)
        truncated = True
    input_ids = list(full_ids)
    labels = [-100] * prompt_len + list(full_ids[prompt_len:])
    return {'input_ids': input_ids, 'labels': labels, 'attention_mask': [1] * len(input_ids),
            'truncated': truncated, 'prompt_tokens': prompt_len,
            'answer_tokens': len(input_ids) - prompt_len,
            'full_tokens': len(full_ids)}, None


def collate(batch, pad_id, max_len=None):
    import torch
    width = max_len or max(len(item['input_ids']) for item in batch)
    ids, labels, masks = [], [], []
    for item in batch:
        n = len(item['input_ids'])
        pad = width - n
        ids.append(item['input_ids'] + [pad_id] * pad)
        labels.append(item['labels'] + [-100] * pad)
        masks.append(item['attention_mask'] + [0] * pad)
    return {'input_ids': torch.tensor(ids, dtype=torch.long),
            'labels': torch.tensor(labels, dtype=torch.long),
            'attention_mask': torch.tensor(masks, dtype=torch.long)}


def inspect(tokenizer, samples, max_seq_len, skip_too_long):
    lengths = []
    kept = 0
    for sample in samples:
        encoded, error = encode_sample(tokenizer, sample, max_seq_len)
        if error:
            lengths.append(error)
            continue
        lengths.append({'id': sample.get('id'), 'prompt_tokens': encoded['prompt_tokens'],
                        'answer_tokens': encoded['answer_tokens'],
                        'full_tokens': encoded['full_tokens'], 'truncated': encoded['truncated']})
        if not skip_too_long or not encoded['truncated']:
            kept += 1
    print(json.dumps({'samples': len(samples), 'kept_with_skip_too_long': kept,
                      'max_seq_len': max_seq_len, 'lengths': lengths}, ensure_ascii=False))
    return kept


def main():
    set_env()
    parser = argparse.ArgumentParser()
    parser.add_argument('--model', default=r'D:\chatgpt\mango-agent\local-model\train-models\qwen2.5-3b-instruct')
    parser.add_argument('--data', default=str(ROOT / 'bench' / 'distill-sft-train-20261222.jsonl'))
    parser.add_argument('--out', default=r'D:\chatgpt\mango-agent\local-model\training\qwen2.5-3b-lora-pilot')
    parser.add_argument('--max-seq-len', type=int, default=4096)
    parser.add_argument('--epochs', type=int, default=2)
    parser.add_argument('--lr', type=float, default=1e-4)
    parser.add_argument('--rank', type=int, default=16)
    parser.add_argument('--alpha', type=int, default=32)
    parser.add_argument('--grad-accum', type=int, default=4)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--max-samples', type=int, default=0)
    parser.add_argument('--inspect-only', action='store_true')
    parser.add_argument('--skip-too-long', action='store_true')
    args = parser.parse_args()

    from transformers import AutoTokenizer
    tokenizer = AutoTokenizer.from_pretrained(args.model, local_files_only=True)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    samples = load_samples(args.data, args.max_samples)
    if args.inspect_only:
        inspect(tokenizer, samples, args.max_seq_len, args.skip_too_long)
        return

    import torch
    from transformers import AutoModelForCausalLM, BitsAndBytesConfig
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    torch.cuda.reset_peak_memory_stats()
    started = time.time()
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type='nf4',
                             bnb_4bit_use_double_quant=True,
                             bnb_4bit_compute_dtype=torch.bfloat16)
    model = AutoModelForCausalLM.from_pretrained(args.model, quantization_config=bnb,
                                                 device_map={'': 0}, torch_dtype=torch.bfloat16,
                                                 local_files_only=True, use_kernels=False)
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    model.config.use_cache = False
    lora = LoraConfig(r=args.rank, lora_alpha=args.alpha, lora_dropout=0.05, bias='none',
                      task_type='CAUSAL_LM',
                      target_modules=['q_proj', 'k_proj', 'v_proj', 'o_proj',
                                      'gate_proj', 'up_proj', 'down_proj'])
    model = get_peft_model(model, lora)
    model.train()
    # For assistant-only loss we bypass the full-sequence logits projection:
    # only hidden states at answer positions are projected to vocab, which
    # removes the [seq, 151936] logits tensor that caused 4096-token OOM on 6GB.
    base_model = model.get_base_model() if hasattr(model, 'get_base_model') else model
    trainable = [p for p in model.parameters() if p.requires_grad]
    trainable_count = sum(p.numel() for p in trainable)
    print('trainable params', trainable_count, 'allocated GB', round(torch.cuda.memory_allocated() / 1e9, 2), flush=True)

    examples = []
    skipped = []
    for sample in samples:
        encoded, error = encode_sample(tokenizer, sample, args.max_seq_len)
        if error:
            skipped.append(error)
            continue
        if args.skip_too_long and encoded['truncated']:
            skipped.append({'id': sample.get('id'), 'reason': 'too long', 'tokens': encoded['full_tokens']})
            continue
        encoded['id'] = sample.get('id')
        examples.append(encoded)
    print(json.dumps({'examples': len(examples), 'skipped': len(skipped),
                      'lengths': [(e['id'], e['full_tokens'], e['truncated']) for e in examples]},
                     ensure_ascii=False), flush=True)
    if not examples:
        raise SystemExit('no training examples after filtering')

    optimizer = torch.optim.AdamW(trainable, lr=args.lr, weight_decay=0.0)
    steps_per_epoch = math.ceil(len(examples) / args.grad_accum)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, steps_per_epoch * args.epochs))
    logs = []
    for epoch in range(args.epochs):
        order = list(range(len(examples)))
        random.shuffle(order)
        optimizer.zero_grad()
        for i, index in enumerate(order):
            batch = collate([examples[index]], tokenizer.pad_token_id)
            batch = {k: v.to('cuda') for k, v in batch.items()}
            hidden = base_model.model(input_ids=batch['input_ids'],
                                      attention_mask=batch['attention_mask'],
                                      use_cache=False).last_hidden_state
            labels = batch['labels']
            # Causal LM shift: hidden[t] predicts labels[t+1].
            shift_hidden = hidden[:, :-1, :]
            shift_labels = labels[:, 1:]
            answer_mask = shift_labels != -100
            selected = shift_hidden[answer_mask]
            logits = base_model.lm_head(selected)
            loss = torch.nn.functional.cross_entropy(logits.float(), shift_labels[answer_mask])
            (loss / args.grad_accum).backward()
            item = {'epoch': epoch + 1, 'step': i + 1, 'loss': round(float(loss.detach().cpu()), 4),
                    'id': examples[index]['id'], 'tokens': len(examples[index]['input_ids'])}
            logs.append(item)
            print(json.dumps(item, ensure_ascii=False), flush=True)
            if (i + 1) % args.grad_accum == 0:
                torch.nn.utils.clip_grad_norm_(trainable, 1.0)
                optimizer.step()
                optimizer.zero_grad()
                scheduler.step()
            del batch, hidden, selected, logits, loss
            torch.cuda.empty_cache()
        if (len(order) % args.grad_accum) != 0:
            torch.nn.utils.clip_grad_norm_(trainable, 1.0)
            optimizer.step()
            optimizer.zero_grad()
            scheduler.step()
    model.save_pretrained(out / 'adapter')
    tokenizer.save_pretrained(out / 'adapter')
    peak = round(torch.cuda.max_memory_allocated() / 1e9, 2)
    summary = {'schema': 'distill-lora-run/1', 'created_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
               'model': args.model, 'data': args.data, 'out': str(out),
               'args': vars(args), 'examples': len(examples), 'skipped': skipped,
               'trainable_params': trainable_count, 'peak_cuda_allocated_gb': peak,
               'elapsed_seconds': round(time.time() - started, 1),
               'loss_first': logs[0]['loss'] if logs else None,
               'loss_last': logs[-1]['loss'] if logs else None,
               'logs': logs}
    (out / 'train-summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                                            encoding='utf-8')
    print(json.dumps({'out': str(out), 'peak_cuda_allocated_gb': peak,
                      'elapsed_seconds': summary['elapsed_seconds'],
                      'loss_first': summary['loss_first'], 'loss_last': summary['loss_last']},
                     ensure_ascii=False))


if __name__ == '__main__':
    main()

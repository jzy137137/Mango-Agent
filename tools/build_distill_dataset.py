"""Build SFT JSONL from recorded teacher/student runs.

Each sample: messages = model-request-N.json + assistant canonical JSON decision.
Only clean runs (no gate rejections / unparsed rounds) are included for the pilot.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path


def clean_run(state):
    for item in state.get('trajectory') or []:
        if item.get('actor') == 'model' and item.get('action') in ('unparsed',):
            return False
        if item.get('actor') == 'gate' and item.get('action') in (
                'rejected', 'retry_rejected', 'partial_reject'):
            return False
        if item.get('actor') == 'program' and item.get('action') in ('rejected_decision', 'retry_failed'):
            return False
    if state.get('json_repairs') or state.get('rejected_finish'):
        return False
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runs-record', required=True)
    parser.add_argument('--out', required=True, help='output JSONL')
    parser.add_argument('--split', default='train')
    parser.add_argument('--include-unclean', action='store_true')
    parser.add_argument('--summary', default='')
    args = parser.parse_args()
    record = json.loads(Path(args.runs_record).read_text(encoding='utf-8'))
    samples = []
    skipped = []
    for info in record.get('runs') or []:
        if args.split != 'all' and info.get('split') != args.split:
            continue
        run_dir = Path(info.get('run_dir') or '')
        state_file = run_dir / 'state.json'
        if not state_file.is_file():
            skipped.append({'task_id': info.get('task_id'), 'reason': 'missing state.json'})
            continue
        state = json.loads(state_file.read_text(encoding='utf-8'))
        if not args.include_unclean and not clean_run(state):
            skipped.append({'task_id': info.get('task_id'), 'reason': 'gate/unparsed/repair history'})
            continue
        rounds = sorted(run_dir.glob('model-request-*.json'),
                        key=lambda path: int(path.stem.rsplit('-', 1)[-1]))
        for request_file in rounds:
            number = int(request_file.stem.rsplit('-', 1)[-1])
            decision_file = run_dir / f'model-round-{number}.json'
            if not decision_file.is_file():
                skipped.append({'task_id': info.get('task_id'), 'round': number,
                                'reason': 'missing model-round'})
                continue
            messages = json.loads(request_file.read_text(encoding='utf-8'))
            decision = json.loads(decision_file.read_text(encoding='utf-8'))
            target = json.dumps(decision, ensure_ascii=False)
            sample = {
                'id': f"{info.get('task_id')}-r{number}",
                'task_id': info.get('task_id'),
                'split': info.get('split'),
                'kind': info.get('kind'),
                'run_dir': str(run_dir),
                'round': number,
                'messages': messages + [{'role': 'assistant', 'content': target}],
                'meta': {'review_status': info.get('review_status'),
                         'status': state.get('status'), 'action': decision.get('action'),
                         'source_model': record.get('label', 'teacher')},
            }
            samples.append(sample)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('w', encoding='utf-8') as stream:
        for sample in samples:
            stream.write(json.dumps(sample, ensure_ascii=False) + '\n')
    summary = {'schema': 'distill-sft-summary/1', 'created_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
               'runs_record': str(args.runs_record), 'split': args.split, 'out': str(out),
               'samples': len(samples), 'by_kind': {}, 'tasks': sorted({s['task_id'] for s in samples}),
               'skipped': skipped,
               'total_messages_chars': sum(len(json.dumps(s['messages'], ensure_ascii=False)) for s in samples)}
    for sample in samples:
        kind = sample.get('kind') or 'unknown'
        summary['by_kind'][kind] = summary['by_kind'].get(kind, 0) + 1
    summary_path = Path(args.summary) if args.summary else out.with_suffix('.summary.json')
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({k: summary[k] for k in ('samples', 'by_kind', 'tasks', 'skipped',
                                              'total_messages_chars')}, ensure_ascii=False))


if __name__ == '__main__':
    main()

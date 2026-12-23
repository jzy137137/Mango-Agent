"""Build standard AC20 finding-accuracy manifests for run_accuracy_eval.py.

Reads data/ac20-eval-cases.json (19 truth + 10 non-truth: 2 negative + 8 non_truth)
and writes:
  bench/ac20-truth19-20261223.json
  bench/ac20-negatives10-20261223.json
No IDA/API needed; addresses are the original AC20 httpd addresses from the
curated AC20 truth file (binary sha must match when IDA is opened on AC20).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    src = json.loads((ROOT / 'data' / 'ac20-eval-cases.json').read_text(encoding='utf-8-sig'))
    binary = src['binary']
    sha = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    truth_cases = []
    neg_cases = []
    for c in src['cases']:
        label = c.get('label')
        if label in ('overflow', 'cmdi'):
            truth_cases.append({
                'name': c['name'], 'truth': c['name'].lower(),
                'address': c['address'], 'label': label, 'focus': c.get('focus') or label,
                'cves': [c['cve']] if c.get('cve') else [],
                'cve': c.get('cve'), 'handler': c.get('handler'),
                'handler_address': c.get('handler_address'),
                'endpoint': c.get('endpoint'),
            })
        elif label in ('negative', 'non_truth'):
            neg_cases.append({
                'name': c['name'], 'address': c['address'],
                'label': 'negative', 'original_label': label,
                'focus': c.get('focus') or 'cmdi',
            })
    truth = {
        'schema': 'accuracy-truth/1', 'date': '2026-12-23',
        'firmware': 'AC20 (Tenda AC20 httpd)', 'version': src.get('version'),
        'binary': binary, 'binary_sha256': sha,
        'ida_binary': binary,
        'note': ('AC20 NVD CVE function-level truth: 19 functions / 19 CVEs '
                 '(18 overflow + 1 cmdi), from data/ac20-eval-cases.json; '
                 'CVE-9091 hardcoded shadow excluded. Addresses are original AC20 '
                 'httpd addresses; IDA must be opened on this binary/sha.'),
        'cases': truth_cases,
    }
    negatives = {
        'schema': 'accuracy-negatives/1', 'date': '2026-12-23',
        'firmware': 'AC20', 'binary': binary, 'binary_sha256': sha,
        'note': ('AC20 10 known non-truth functions: 2 label=negative + 8 label=non_truth '
                 'from data/ac20-eval-cases.json. Non-exhaustive; positive findings on '
                 'other untested functions are not counted here.'),
        'cases': neg_cases,
    }
    out_t = ROOT / 'bench' / 'ac20-truth19-20261223.json'
    out_n = ROOT / 'bench' / 'ac20-negatives10-20261223.json'
    out_t.write_text(json.dumps(truth, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    out_n.write_text(json.dumps(negatives, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'truth_cases': len(truth_cases), 'negatives': len(neg_cases),
                      'binary_sha256': sha, 'truth_file': str(out_t),
                      'negatives_file': str(out_n)}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()

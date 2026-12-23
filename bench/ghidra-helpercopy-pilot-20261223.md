# Finding Accuracy Eval

- date: 2026-12-23 20:48:24
- label: `ghidra-helpercopy-pilot`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `cloud-agent`; objective: `balanced`; escalate: False

## Summary

```json
{
  "truth_n": 1,
  "tp": 1,
  "fn": 0,
  "recall": 1.0,
  "negatives_n": 0,
  "fp": 0,
  "tn": 0,
  "false_positive_rate": null,
  "precision": 1.0,
  "f1": 1.0,
  "supported_cases": 1,
  "evidence_verified_n": 1,
  "evidence_verified_rate": 1.0,
  "completed": 1,
  "errors": 0,
  "prefiltered_cases": 0,
  "api_cases": 1,
  "model_requests_total": 2,
  "prompt_tokens_total": 12385,
  "completion_tokens_total": 1043,
  "total_tokens_total": 13428,
  "seconds_total_wall": 9.4,
  "tool_calls_total": 7
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| formQuickIndex | overflow | completed | supported | ✓ | - | 2/7 | 9.4 | 13428 | explore-20261223-204825-73a339 |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

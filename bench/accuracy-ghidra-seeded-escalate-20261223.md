# Finding Accuracy Eval

- date: 2026-12-23 20:11:01
- label: `accuracy-ghidra-seeded-escalate`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `auto`; objective: `balanced`; escalate: True

## Summary

```json
{
  "truth_n": 2,
  "tp": 0,
  "fn": 2,
  "recall": 0.0,
  "negatives_n": 0,
  "fp": 0,
  "tn": 0,
  "false_positive_rate": null,
  "precision": null,
  "f1": 0.0,
  "supported_cases": 0,
  "evidence_verified_n": 0,
  "evidence_verified_rate": null,
  "completed": 2,
  "errors": 0,
  "prefiltered_cases": 0,
  "api_cases": 2,
  "model_requests_total": 7,
  "prompt_tokens_total": 61320,
  "completion_tokens_total": 2650,
  "total_tokens_total": 63970,
  "seconds_total_wall": 53.3,
  "tool_calls_total": 23
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| formSetSafeWanWebMan | overflow | completed | insufficient_evidence | ✗ | - | 5/16 | 34.1 | 41172 | explore-20261223-201120-2d89dc |
| fromWizardHandle | overflow | completed | insufficient_evidence | ✗ | - | 2/7 | 19.2 | 22798 | explore-20261223-201111-62416b |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

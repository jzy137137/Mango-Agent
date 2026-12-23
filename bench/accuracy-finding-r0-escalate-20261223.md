# Finding Accuracy Eval

- date: 2026-12-23 15:04:51
- label: `accuracy-r0-escalate`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `auto`; objective: `balanced`; escalate: True

## Summary

```json
{
  "truth_n": 4,
  "tp": 1,
  "fn": 3,
  "recall": 0.25,
  "negatives_n": 0,
  "fp": 0,
  "tn": 0,
  "false_positive_rate": null,
  "precision": 1.0,
  "f1": 0.4,
  "supported_cases": 1,
  "evidence_verified_n": 1,
  "evidence_verified_rate": 1.0,
  "completed": 4,
  "errors": 0,
  "model_requests_total": 16,
  "prompt_tokens_total": 158767,
  "completion_tokens_total": 5757,
  "total_tokens_total": 164524,
  "seconds_total_wall": 231.4,
  "tool_calls_total": 49
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| formQuickIndex | overflow | completed | insufficient_evidence | ✗ | - | 3/10 | 60.3 | 21773 | explore-20261223-150530-e4a25c |
| formSetSafeWanWebMan | overflow | completed | insufficient_evidence | ✗ | - | 5/16 | 65.6 | 42848 | explore-20261223-150530-d5291e |
| fromAdvSetLanip | overflow | completed | insufficient_evidence | ✗ | - | 5/14 | 70.4 | 64414 | explore-20261223-150552-ab2dec |
| fromWizardHandle | overflow | completed | supported | ✓ | - | 3/9 | 35.1 | 35489 | explore-20261223-150557-711eb9 |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

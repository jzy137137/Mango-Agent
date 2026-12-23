# Finding Accuracy Eval

- date: 2026-12-23 15:24:12
- label: `accuracy-finding-r1-escalate`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `auto`; objective: `balanced`; escalate: True

## Summary

```json
{
  "truth_n": 5,
  "tp": 0,
  "fn": 5,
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
  "completed": 5,
  "errors": 0,
  "model_requests_total": 21,
  "prompt_tokens_total": 199768,
  "completion_tokens_total": 7770,
  "total_tokens_total": 207538,
  "seconds_total_wall": 327.4,
  "tool_calls_total": 60
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | insufficient_evidence | ✗ | - | 6/14 | 71.8 | 56045 | explore-20261223-152457-2dc1c2 |
| formQuickIndex | overflow | completed | insufficient_evidence | ✗ | - | 2/7 | 52.1 | 13681 | explore-20261223-152450-6f2d66 |
| formSetSafeWanWebMan | overflow | completed | insufficient_evidence | ✗ | - | 6/14 | 63.8 | 50877 | explore-20261223-152540-0a1961 |
| fromAdvSetLanip | overflow | completed | insufficient_evidence | ✗ | - | 4/15 | 63.8 | 50516 | explore-20261223-152604-b610aa |
| fromSetWirelessRepeat | overflow | completed | insufficient_evidence | ✗ | - | 3/10 | 75.9 | 36419 | explore-20261223-152700-8d24c5 |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

# Finding Accuracy Eval

- date: 2026-12-23 17:51:16
- label: `ghidra-mock-smoke2`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `cloud-agent`; objective: `fast`; escalate: False

## Summary

```json
{
  "truth_n": 1,
  "tp": 0,
  "fn": 1,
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
  "completed": 1,
  "errors": 0,
  "model_requests_total": 2,
  "prompt_tokens_total": 11895,
  "completion_tokens_total": 167,
  "total_tokens_total": 12062,
  "seconds_total_wall": 0.6,
  "tool_calls_total": 6
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 12062 | explore-20261223-175117-a59f83 |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

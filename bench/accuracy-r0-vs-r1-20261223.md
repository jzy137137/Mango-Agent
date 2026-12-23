# Accuracy R0 vs R1 comparison

## Tool/protocol

| metric | R0 | R1 | Δ R1-R0 |
|---|---:|---:|---:|
| pass_at_1_rate | 1.0 | 1.0 | 0.0 |
| protocol_pass_rate | 1.0 | 1.0 | 0.0 |
| mean_tool_precision | 1.0 | 1.0 | 0.0 |
| mean_required_tool_recall | 1.0 | 1.0 | 0.0 |
| mean_arg_accuracy | 1.0 | 1.0 | 0.0 |
| any_of_hit_rate | 1.0 | 1.0 | 0.0 |

## Finding

| metric | R0 | R1 | Δ R1-R0 |
|---|---:|---:|---:|
| truth_n | 35 | 35 | None |
| tp | 31 | 30 | None |
| recall | 0.8857 | 0.8571 | -0.0286 |
| negatives_n | 5 | 5 | None |
| fp | 0 | 0 | None |
| false_positive_rate | 0.0 | 0.0 | 0.0 |
| precision | 1.0 | 1.0 | 0.0 |
| f1 | 0.9394 | 0.9231 | -0.0163 |
| evidence_verified_rate | 1.0 | 1.0 | 0.0 |
| completed | 40 | 40 | None |
| model_requests_total | 144 | 145 | None |
| total_tokens_total | 1438972 | 1498873 | None |
| seconds_total_wall | 1683.1 | 1341.7 | None |

Combined recall (baseline + escalation): R0=0.9143, R1=0.8571

## Changes

- tool per-task pass changes: []
- finding per-case truth changes: [{'case': 'addWifiMacFilter', 'r0_supported': True, 'r1_supported': False}, {'case': 'fromSetWirelessRepeat', 'r0_supported': True, 'r1_supported': False}, {'case': 'fromWizardHandle', 'r0_supported': False, 'r1_supported': True}]

## Escalation

```json
{
  "r0": {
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
    "tool_calls_total": 49,
    "seconds_total_wall": 231.4
  },
  "r1": {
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
    "tool_calls_total": 60,
    "seconds_total_wall": 327.4
  }
}
```

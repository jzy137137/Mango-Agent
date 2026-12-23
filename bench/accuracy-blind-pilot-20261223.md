# AC15 Blind Mining Eval (unseeded)

- date: 2026-12-23 15:43:58
- label: `blind-pilot`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- task: 对这份固件 httpd 做只读自主静态分析：请自主发现并核验命令注入或缓冲区溢出等可支持的风险候选，给出 findings；没有可靠证据就 insufficient_evidence。不要依赖 Mango 告警。
- focus: `general`; objective: `accurate`; max_rounds=None; max_tools=None

## Summary

```json
{
  "runs": 1,
  "completed": 1,
  "budget_exhausted": 0,
  "model_error": 0,
  "mean_truth_fn_recall": 0.0286,
  "max_truth_fn_recall": 0.0286,
  "min_truth_fn_recall": 0.0286,
  "mean_truth_cve_recall": 0.0233,
  "mean_precision_relative_nvd": 1.0,
  "total_supported_findings": 1,
  "total_unique_supported_addresses": 1,
  "total_truth_hits": 1,
  "total_non_truth_supported": 0,
  "total_negative_hits": 0,
  "union_truth_found": 1,
  "union_truth_recall": 0.0286,
  "union_cve_found": 1,
  "union_cve_recall": 0.0233,
  "union_truth_names": [
    "formWriteFacMac"
  ],
  "union_cve_ids": [
    "CVE-2024-2812"
  ],
  "mean_rounds": 6.0,
  "mean_tool_calls": 17.0,
  "total_model_requests": 6,
  "total_tokens": 61295,
  "total_seconds_wall": 59.8,
  "mean_candidate_queue_calls": 2.0,
  "mean_candidate_truth_seen": 6.0,
  "max_candidate_truth_seen": 6
}
```

## Per-run

| run | status | review | fn recall | CVE recall | supported | non-truth | candidate truth seen | rounds/tools | tokens | seconds |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| 1 | completed | supported | 0.0286 | 0.0233 | 1 | 0 | 6 | 6/17 | 61295 | 59.8 |

## Findings per run

### run 1 (completed, supported)

- truth hits: formWriteFacMac
  - 0x45040: formWriteFacMac 中请求参数 mac 未校验即拼入命令串（命令注入静态假设）

## Notes

- Blind = no seed function address/name/type is given to the agent; only binary + generic task + focus.
- Ground truth = AC15 NVD-named functions mapped to rebuild4 addresses (35 functions / 43 CVEs); negatives = 5 mapped known non-truth functions.
- precision_relative_nvd = unique supported addresses matching truth / all unique supported addresses; non-truth supported findings may include real bugs not listed in NVD truth, so treat as FP-like relative to NVD truth, not absolute.
- A run only sees a bounded budget; low recall may reflect exploration budget/candidate coverage, not confirmation ability.

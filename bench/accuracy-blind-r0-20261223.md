# AC15 Blind Mining Eval (unseeded)

- date: 2026-12-23 15:55:12
- label: `blind-r0`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- task: 对这份固件 httpd 做只读自主静态分析，寻找命令注入或缓冲区溢出等可支持的风险候选。请先用 candidate_queue 分页浏览候选（count 取 100，用 next_offset 翻页），再从中选出高价值候选，用 extract_chains/entry_role/classify_source/decompile 等取证并给出 findings；没有可靠证据就 insufficient_evidence。不要依赖 Mango 告警。
- focus: `general`; objective: `accurate`; max_rounds=None; max_tools=None

## Summary

```json
{
  "runs": 3,
  "completed": 3,
  "budget_exhausted": 0,
  "model_error": 0,
  "mean_truth_fn_recall": 0.0,
  "max_truth_fn_recall": 0,
  "min_truth_fn_recall": 0,
  "mean_truth_cve_recall": 0.0,
  "mean_precision_relative_nvd": null,
  "total_supported_findings": 0,
  "total_unique_supported_addresses": 0,
  "total_truth_hits": 0,
  "total_non_truth_supported": 0,
  "total_negative_hits": 0,
  "union_truth_found": 0,
  "union_truth_recall": 0.0,
  "union_cve_found": 0,
  "union_cve_recall": 0.0,
  "union_truth_names": [],
  "union_cve_ids": [],
  "mean_rounds": 7.33,
  "mean_tool_calls": 18.67,
  "total_model_requests": 22,
  "total_tokens": 246987,
  "total_seconds_wall": 255.3,
  "mean_candidate_queue_calls": 2.33,
  "mean_candidate_truth_seen": 18.33,
  "max_candidate_truth_seen": 33
}
```

## Per-run

| run | status | review | fn recall | CVE recall | supported | non-truth | candidate truth seen | rounds/tools | tokens | seconds |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| 1 | completed | contradicted | 0.0 | 0.0 | 0 | 0 | 6 | 8/18 | 86946 | 83.0 |
| 2 | completed | insufficient_evidence | 0.0 | 0.0 | 0 | 0 | 16 | 7/20 | 79007 | 77.8 |
| 3 | completed | insufficient_evidence | 0.0 | 0.0 | 0 | 0 | 33 | 7/18 | 81034 | 94.5 |

## Findings per run

### run 1 (completed, contradicted)

- truth hits: none

### run 2 (completed, insufficient_evidence)

- truth hits: none

### run 3 (completed, insufficient_evidence)

- truth hits: none

## Notes

- Blind = no seed function address/name/type is given to the agent; only binary + generic task + focus.
- Ground truth = AC15 NVD-named functions mapped to rebuild4 addresses (35 functions / 43 CVEs); negatives = 5 mapped known non-truth functions.
- precision_relative_nvd = unique supported addresses matching truth / all unique supported addresses; non-truth supported findings may include real bugs not listed in NVD truth, so treat as FP-like relative to NVD truth, not absolute.
- A run only sees a bounded budget; low recall may reflect exploration budget/candidate coverage, not confirmation ability.

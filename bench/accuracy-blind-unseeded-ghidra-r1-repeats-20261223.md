# AC15 Blind Mining Eval (unseeded)

- date: 2026-12-23 21:02:14
- label: `ghidra-unseeded-r1-repeats`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- task: 对这份固件 httpd 做只读自主静态分析：请自主发现并核验命令注入或缓冲区溢出等可支持的风险候选，给出 findings；没有可靠证据就 insufficient_evidence。不要依赖 Mango 告警。
- focus: `general`; objective: `maximum`; max_rounds=None; max_tools=None

## Summary

```json
{
  "runs": 4,
  "completed": 4,
  "budget_exhausted": 0,
  "model_error": 0,
  "mean_truth_fn_recall": 0.0428,
  "max_truth_fn_recall": 0.0571,
  "min_truth_fn_recall": 0.0286,
  "mean_truth_cve_recall": 0.0349,
  "mean_precision_relative_nvd": 1.0,
  "total_supported_findings": 6,
  "total_unique_supported_addresses": 6,
  "total_truth_hits": 6,
  "total_non_truth_supported": 0,
  "total_negative_hits": 0,
  "union_truth_found": 3,
  "union_truth_recall": 0.0857,
  "union_cve_found": 3,
  "union_cve_recall": 0.0698,
  "union_truth_names": [
    "formQuickIndex",
    "formSetClientState",
    "formWriteFacMac"
  ],
  "union_cve_ids": [
    "CVE-2022-46109",
    "CVE-2024-2808",
    "CVE-2024-2812"
  ],
  "mean_rounds": 6.5,
  "mean_tool_calls": 18.5,
  "total_model_requests": 26,
  "total_tokens": 299317,
  "total_seconds_wall": 79.1,
  "mean_candidate_queue_calls": 2.0,
  "mean_candidate_truth_seen": 6.0,
  "max_candidate_truth_seen": 6
}
```

## Per-run

| run | status | review | fn recall | CVE recall | supported | non-truth | candidate truth seen | rounds/tools | tokens | seconds |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|
| 1 | completed | supported | 0.0571 | 0.0465 | 2 | 0 | 6 | 6/20 | 61039 | 15.6 |
| 2 | completed | supported | 0.0286 | 0.0233 | 1 | 0 | 6 | 6/16 | 68890 | 17.5 |
| 3 | completed | supported | 0.0286 | 0.0233 | 1 | 0 | 6 | 6/16 | 79839 | 17.7 |
| 4 | completed | supported | 0.0571 | 0.0465 | 2 | 0 | 6 | 8/22 | 89549 | 28.3 |

## Findings per run

### run 1 (completed, supported)

- truth hits: formSetClientState, formWriteFacMac
  - 0x45040: formWriteFacMac 中请求参数 mac 直接拼入 doSystemCmd 导致命令注入假设
  - 0x611d4: formSetClientState 中请求参数经无宽度限定的 sprintf 写入 544 字节栈缓冲导致溢出假设

### run 2 (completed, supported)

- truth hits: formSetClientState
  - 0x611d4: formSetClientState 将 HTTP 请求参数无界写入栈缓冲区

### run 3 (completed, supported)

- truth hits: formQuickIndex
  - 0x4fd88: formQuickIndex 中请求参数 PPPOEPassword 经无界拷贝助手 FUN_0004f87c 写入 72 字节栈缓冲区，存在缓冲区溢出风险

### run 4 (completed, supported)

- truth hits: formSetClientState, formWriteFacMac
  - 0x45040: formWriteFacMac 请求参数进入 doSystemCmd 命令构造（命令注入假设）
  - 0x611d4: formSetClientState 请求参数经 sprintf 写入局部缓冲（缓冲区溢出假设）

## Notes

- Blind = no seed function address/name/type is given to the agent; only binary + generic task + focus.
- Ground truth = AC15 NVD-named functions mapped to rebuild4 addresses (35 functions / 43 CVEs); negatives = 5 mapped known non-truth functions.
- precision_relative_nvd = unique supported addresses matching truth / all unique supported addresses; non-truth supported findings may include real bugs not listed in NVD truth, so treat as FP-like relative to NVD truth, not absolute.
- A run only sees a bounded budget; low recall may reflect exploration budget/candidate coverage, not confirmation ability.

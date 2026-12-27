# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-27 14:06:21
- label: `ac20-brief-minchains`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 2,
  "truth_in_selected": 0,
  "negatives_in_selected": 0,
  "processed": 2,
  "prefiltered_candidates": 0,
  "api_processed": 2,
  "completed": 2,
  "model_error": 0,
  "truth_supported": 0,
  "truth_in_processed": 0,
  "recall_over_processed_truth": null,
  "truth_n": 19,
  "cve_n": 19,
  "recall_over_selected_truth": null,
  "recall_over_all_truth": 0.0,
  "recall_over_all_truth35": null,
  "cves_supported": 0,
  "cve_recall_over_all": 0.0,
  "cve_recall_over_43": null,
  "supported_candidates_total": 2,
  "non_truth_supported": 2,
  "precision_relative_nvd": 0.0,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 3.0,
  "mean_tool_calls": 9.0,
  "total_model_requests": 7,
  "total_tokens": 84846,
  "total_seconds_wall": 24.1,
  "truth_supported_names": [],
  "truth_missed_names": [],
  "non_truth_supported_cases": [
    {
      "name": "R7WebsSecurityHandler",
      "address": "0x435150",
      "titles": [
        {
          "address": "0x435150",
          "title": "R7WebsSecurityHandler 请求参数 password 经 iVar2 直接 strcpy 至栈缓冲（潜在缓冲区溢出）"
        }
      ]
    },
    {
      "name": "formWifiBasicSet",
      "address": "0x4527bc",
      "titles": [
        {
          "address": "0x4527bc",
          "title": "formWifiBasicSet 的 security_5g 请求参数经 FUN_00451784 无界 strcpy 入 256 字节栈缓冲区（潜在栈溢出）"
        }
      ]
    }
  ],
  "negative_hit_cases": []
}
```

## Per candidate

| name | address | truth | neg | supported | status | review | rounds/tools | tokens | seconds |
|---|---|---|---|---|---|---|---|---:|---:|
| R7WebsSecurityHandler | 0x435150 |  |  | FP | completed | supported | 4/10 | 67016 | 16.7 |
| formWifiBasicSet | 0x4527bc |  |  | FP | completed | supported | 2/8 | 17830 | 7.4 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

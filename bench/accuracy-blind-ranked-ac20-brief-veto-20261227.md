# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-27 14:03:48
- label: `ac20-brief-veto`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 3,
  "truth_in_selected": 0,
  "negatives_in_selected": 0,
  "processed": 3,
  "prefiltered_candidates": 0,
  "api_processed": 3,
  "completed": 3,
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
  "supported_candidates_total": 1,
  "non_truth_supported": 1,
  "precision_relative_nvd": 0.0,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 2.0,
  "mean_tool_calls": 7.0,
  "total_model_requests": 6,
  "total_tokens": 56429,
  "total_seconds_wall": 21.1,
  "truth_supported_names": [],
  "truth_missed_names": [],
  "non_truth_supported_cases": [
    {
      "name": "formSetMacFilterCfg",
      "address": "0x468f10",
      "titles": [
        {
          "address": "0x468f10",
          "title": "formSetMacFilterCfg 静态风险假设（A+ brief 验证）"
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
| formSetParentControlEnable | 0x47760c |  |  |  | completed | insufficient_evidence | 2/7 | 22989 | 8.5 |
| DownloadFlash | 0x49575c |  |  |  | completed | insufficient_evidence | 4/10 | 32337 | 10.5 |
| formSetMacFilterCfg | 0x468f10 |  |  | FP | completed | supported | 0/4 | 1103 | 2.1 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

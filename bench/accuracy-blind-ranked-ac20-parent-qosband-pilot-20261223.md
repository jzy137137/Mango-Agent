# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-24 13:26:13
- label: `ac20-parent-qosband-pilot`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 1,
  "truth_in_selected": 0,
  "negatives_in_selected": 0,
  "processed": 1,
  "prefiltered_candidates": 0,
  "api_processed": 1,
  "completed": 1,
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
  "mean_rounds": 4.0,
  "mean_tool_calls": 8.0,
  "total_model_requests": 4,
  "total_tokens": 40614,
  "total_seconds_wall": 9.1,
  "truth_supported_names": [],
  "truth_missed_names": [],
  "non_truth_supported_cases": [
    {
      "name": "formSetQosBand",
      "address": "0x4a71c4",
      "titles": [
        {
          "address": "0x4a71c4",
          "title": "formSetQosBand 请求参数 list 经 set_qosMib_list 的固定长度栈缓冲区复制存在溢出风险"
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
| formSetQosBand | 0x4a71c4 |  |  | FP | completed | supported | 4/8 | 40614 | 9.1 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

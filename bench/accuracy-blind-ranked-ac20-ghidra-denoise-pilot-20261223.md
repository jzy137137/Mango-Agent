# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 23:15:50
- label: `ac20-denoise-pilot`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 2,
  "truth_in_selected": 2,
  "negatives_in_selected": 0,
  "processed": 2,
  "prefiltered_candidates": 0,
  "api_processed": 2,
  "completed": 2,
  "model_error": 0,
  "truth_supported": 0,
  "truth_in_processed": 2,
  "recall_over_processed_truth": 0.0,
  "truth_n": 19,
  "cve_n": 19,
  "recall_over_selected_truth": 0.0,
  "recall_over_all_truth": 0.0,
  "recall_over_all_truth35": null,
  "cves_supported": 0,
  "cve_recall_over_all": 0.0,
  "cve_recall_over_43": null,
  "supported_candidates_total": 0,
  "non_truth_supported": 0,
  "precision_relative_nvd": null,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 3.0,
  "mean_tool_calls": 9.5,
  "total_model_requests": 6,
  "total_tokens": 56727,
  "total_seconds_wall": 17.4,
  "truth_supported_names": [],
  "truth_missed_names": [
    "formSetRebootTimer",
    "fromSetWirelessRepeat"
  ],
  "non_truth_supported_cases": [],
  "negative_hit_cases": []
}
```

## Per candidate

| name | address | truth | neg | supported | status | review | rounds/tools | tokens | seconds |
|---|---|---|---|---|---|---|---|---:|---:|
| fromSetWirelessRepeat | 0x45d628 | Y |  |  | completed | insufficient_evidence | 4/12 | 39747 | 9.9 |
| formSetRebootTimer | 0x4972dc | Y |  |  | completed | insufficient_evidence | 2/7 | 16980 | 7.5 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-27 13:36:57
- label: `ac20-brief-integrated`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 3,
  "truth_in_selected": 3,
  "negatives_in_selected": 0,
  "processed": 3,
  "prefiltered_candidates": 0,
  "api_processed": 3,
  "completed": 3,
  "model_error": 0,
  "truth_supported": 3,
  "truth_in_processed": 3,
  "recall_over_processed_truth": 1.0,
  "truth_n": 19,
  "cve_n": 19,
  "recall_over_selected_truth": 1.0,
  "recall_over_all_truth": 0.1579,
  "recall_over_all_truth35": null,
  "cves_supported": 3,
  "cve_recall_over_all": 0.1579,
  "cve_recall_over_43": null,
  "supported_candidates_total": 3,
  "non_truth_supported": 0,
  "precision_relative_nvd": 1.0,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 1.33,
  "mean_tool_calls": 7.0,
  "total_model_requests": 4,
  "total_tokens": 53535,
  "total_seconds_wall": 15.0,
  "truth_supported_names": [
    "GetParentControlInfo",
    "formSetFirewallCfg",
    "fromSetWirelessRepeat"
  ],
  "truth_missed_names": [],
  "non_truth_supported_cases": [],
  "negative_hit_cases": []
}
```

## Per candidate

| name | address | truth | neg | supported | status | review | rounds/tools | tokens | seconds |
|---|---|---|---|---|---|---|---|---:|---:|
| formSetFirewallCfg | 0x4874d0 | Y |  | ✓ | completed | supported | 0/4 | 1209 | 1.9 |
| GetParentControlInfo | 0x47345c | Y |  | ✓ | completed | supported | 0/4 | 1550 | 2.0 |
| fromSetWirelessRepeat | 0x45d628 | Y |  | ✓ | completed | supported | 4/13 | 50776 | 11.1 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

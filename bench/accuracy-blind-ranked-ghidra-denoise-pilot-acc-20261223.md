# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 23:15:28
- label: `ghidra-denoise-pilot-acc`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`accurate`, max_rounds=None, max_tools=None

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
  "truth_supported": 2,
  "truth_in_processed": 2,
  "recall_over_processed_truth": 1.0,
  "truth_n": 35,
  "cve_n": 43,
  "recall_over_selected_truth": 1.0,
  "recall_over_all_truth": 0.0571,
  "recall_over_all_truth35": 0.0571,
  "cves_supported": 2,
  "cve_recall_over_all": 0.0465,
  "cve_recall_over_43": 0.0465,
  "supported_candidates_total": 2,
  "non_truth_supported": 0,
  "precision_relative_nvd": 1.0,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 3.5,
  "mean_tool_calls": 9.5,
  "total_model_requests": 7,
  "total_tokens": 69418,
  "total_seconds_wall": 23.0,
  "truth_supported_names": [
    "formSetVirtualSer",
    "fromSetRouteStatic"
  ],
  "truth_missed_names": [],
  "non_truth_supported_cases": [],
  "negative_hit_cases": []
}
```

## Per candidate

| name | address | truth | neg | supported | status | review | rounds/tools | tokens | seconds |
|---|---|---|---|---|---|---|---|---:|---:|
| formSetVirtualSer | 0x76a4c | Y |  | ✓ | completed | supported | 4/9 | 38039 | 13.0 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 3/10 | 31379 | 10.0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

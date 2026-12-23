# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 20:11:38
- label: `blind-ranked-ghidra-retry`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`accurate`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 1,
  "truth_in_selected": 1,
  "negatives_in_selected": 0,
  "processed": 1,
  "prefiltered_candidates": 0,
  "api_processed": 1,
  "completed": 1,
  "model_error": 0,
  "truth_supported": 1,
  "truth_in_processed": 1,
  "recall_over_processed_truth": 1.0,
  "recall_over_selected_truth": 1.0,
  "recall_over_all_truth35": 0.0286,
  "cves_supported": 1,
  "cve_recall_over_43": 0.0233,
  "supported_candidates_total": 1,
  "non_truth_supported": 0,
  "precision_relative_nvd": 1.0,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 4.0,
  "mean_tool_calls": 8.0,
  "total_model_requests": 4,
  "total_tokens": 44943,
  "total_seconds_wall": 19.8,
  "truth_supported_names": [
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
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 4/8 | 44943 | 19.8 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth35 is a lower-bound projection.

# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-27 14:53:36
- label: `ac20-brief-secondverify-pilot`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 4,
  "truth_in_selected": 1,
  "negatives_in_selected": 0,
  "processed": 4,
  "prefiltered_candidates": 0,
  "api_processed": 4,
  "completed": 4,
  "model_error": 0,
  "truth_supported": 1,
  "truth_in_processed": 1,
  "recall_over_processed_truth": 1.0,
  "truth_n": 19,
  "cve_n": 19,
  "recall_over_selected_truth": 1.0,
  "recall_over_all_truth": 0.0526,
  "recall_over_all_truth35": null,
  "cves_supported": 1,
  "cve_recall_over_all": 0.0526,
  "cve_recall_over_43": null,
  "supported_candidates_total": 2,
  "non_truth_supported": 1,
  "precision_relative_nvd": 0.5,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 0.0,
  "mean_tool_calls": 4.0,
  "total_model_requests": 0,
  "total_tokens": 6951,
  "total_seconds_wall": 18.4,
  "truth_supported_names": [
    "fromSetWirelessRepeat"
  ],
  "truth_missed_names": [],
  "non_truth_supported_cases": [
    {
      "name": "formWifiBasicSet",
      "address": "0x4527bc",
      "titles": [
        {
          "address": "0x4527bc",
          "title": "formWifiBasicSet 静态风险假设（A+ brief 验证）"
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
| R7WebsSecurityHandler | 0x435150 |  |  |  | completed | insufficient_evidence | 0/4 | 1571 | 4.8 |
| formWifiBasicSet | 0x4527bc |  |  | FP | completed | supported | 0/4 | 1587 | 4.8 |
| fromSetWirelessRepeat | 0x45d628 | Y |  | ✓ | completed | supported | 0/4 | 1871 | 4.4 |
| FUN_0048c1d8 | 0x48c1d8 |  |  |  | completed | insufficient_evidence | 0/4 | 1922 | 4.4 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

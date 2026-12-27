# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-27 13:47:11
- label: `ac20-brief-final`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 8,
  "truth_in_selected": 6,
  "negatives_in_selected": 0,
  "processed": 8,
  "prefiltered_candidates": 0,
  "api_processed": 8,
  "completed": 8,
  "model_error": 0,
  "truth_supported": 6,
  "truth_in_processed": 6,
  "recall_over_processed_truth": 1.0,
  "truth_n": 19,
  "cve_n": 19,
  "recall_over_selected_truth": 1.0,
  "recall_over_all_truth": 0.3158,
  "recall_over_all_truth35": null,
  "cves_supported": 6,
  "cve_recall_over_all": 0.3158,
  "cve_recall_over_43": null,
  "supported_candidates_total": 8,
  "non_truth_supported": 2,
  "precision_relative_nvd": 0.75,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 0.0,
  "mean_tool_calls": 4.0,
  "total_model_requests": 0,
  "total_tokens": 10121,
  "total_seconds_wall": 18.1,
  "truth_supported_names": [
    "GetParentControlInfo",
    "formSetFirewallCfg",
    "formSetPPTPServer",
    "formSetRebootTimer",
    "fromSetWirelessRepeat",
    "saveParentControlInfo"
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
    },
    {
      "name": "formSetVirtualSer",
      "address": "0x481b1c",
      "titles": [
        {
          "address": "0x481b1c",
          "title": "formSetVirtualSer 静态风险假设（A+ brief 验证）"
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
| formSetFirewallCfg | 0x4874d0 | Y |  | ✓ | completed | supported | 0/4 | 1164 | 2.2 |
| GetParentControlInfo | 0x47345c | Y |  | ✓ | completed | supported | 0/4 | 1522 | 2.2 |
| formWifiBasicSet | 0x4527bc |  |  | FP | completed | supported | 0/4 | 665 | 2.1 |
| fromSetWirelessRepeat | 0x45d628 | Y |  | ✓ | completed | supported | 0/4 | 902 | 3.0 |
| saveParentControlInfo | 0x475860 | Y |  | ✓ | completed | supported | 0/4 | 1268 | 2.3 |
| formSetPPTPServer | 0x478690 | Y |  | ✓ | completed | supported | 0/4 | 2203 | 2.4 |
| formSetVirtualSer | 0x481b1c |  |  | FP | completed | supported | 0/4 | 1288 | 1.8 |
| formSetRebootTimer | 0x4972dc | Y |  | ✓ | completed | supported | 0/4 | 1109 | 2.1 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

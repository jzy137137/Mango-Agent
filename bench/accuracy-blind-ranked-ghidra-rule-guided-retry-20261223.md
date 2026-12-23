# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 20:37:39
- label: `blind-ranked-ghidra-rule-guided-retry`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`balanced`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 14,
  "truth_in_selected": 2,
  "negatives_in_selected": 0,
  "processed": 14,
  "prefiltered_candidates": 0,
  "api_processed": 14,
  "completed": 14,
  "model_error": 0,
  "truth_supported": 1,
  "truth_in_processed": 2,
  "recall_over_processed_truth": 0.5,
  "recall_over_selected_truth": 0.5,
  "recall_over_all_truth35": 0.0286,
  "cves_supported": 1,
  "cve_recall_over_43": 0.0233,
  "supported_candidates_total": 3,
  "non_truth_supported": 2,
  "precision_relative_nvd": 0.3333,
  "negative_hits": 0,
  "negative_fpr": null,
  "mean_rounds": 3.79,
  "mean_tool_calls": 11.86,
  "total_model_requests": 54,
  "total_tokens": 531595,
  "total_seconds_wall": 187.5,
  "truth_supported_names": [
    "fromSetRouteStatic"
  ],
  "truth_missed_names": [
    "formSetSafeWanWebMan"
  ],
  "non_truth_supported_cases": [
    {
      "name": "fromSysStatusHandle",
      "address": "0x560d0",
      "titles": [
        {
          "address": "0x560d0",
          "title": "fromSysStatusHandle 请求派生的 wanid/action 参数经 atoi 流入 doSystemCmd 命令拼接与 printf 格式化 sink"
        }
      ]
    },
    {
      "name": "FUN_00075ac8",
      "address": "0x75ac8",
      "titles": [
        {
          "address": "0x75ac8",
          "title": "handler FUN_00075ac8 请求参数 page 无界进入 sprintf 栈缓冲区（缓冲溢出风险）"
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
| formGetWanStatus | 0x55ea4 |  |  |  | completed | insufficient_evidence | 3/11 | 21714 | 7.5 |
| fromSysStatusHandle | 0x560d0 |  |  | FP | completed | supported | 3/9 | 21297 | 8.8 |
| formGetDeviceDetail | 0x60324 |  |  |  | completed | insufficient_evidence | 4/14 | 48416 | 20.5 |
| formSetSafeWanWebMan | 0x74f60 | Y |  |  | completed | insufficient_evidence | 6/14 | 51558 | 16.7 |
| FUN_00075ac8 | 0x75ac8 |  |  | FP | completed | supported | 4/13 | 33608 | 15.3 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 3/11 | 30188 | 12.8 |
| fromDhcpSetSer | 0x87f2c |  |  |  | completed | insufficient_evidence | 4/15 | 33305 | 16.8 |
| add_white_node | 0x8c7d8 |  |  |  | completed | contradicted | 3/9 | 22136 | 12.4 |
| delWifiMacFilter | 0x95a24 |  |  |  | completed | contradicted | 4/10 | 32703 | 8.9 |
| formWifiMacFilterGet | 0x95e5c |  |  |  | completed | contradicted | 3/10 | 25953 | 15.5 |
| fromSetWifiGusetBasic | 0x9f840 |  |  |  | completed | insufficient_evidence | 4/14 | 62926 | 12.2 |
| formSetRebootTimer | 0xb2584 |  |  |  | completed | contradicted | 2/7 | 16800 | 10.7 |
| formAddMacfilterRule | 0xc3548 |  |  |  | completed | insufficient_evidence | 5/15 | 65634 | 11.4 |
| formDelMacfilterRule | 0xc4be8 |  |  |  | completed | insufficient_evidence | 5/14 | 65357 | 18.0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth35 is a lower-bound projection.

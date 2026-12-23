# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 16:03:37
- label: `blind-ranked-pilot`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=20
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 20,
  "truth_in_selected": 6,
  "negatives_in_selected": 1,
  "processed": 20,
  "completed": 18,
  "model_error": 0,
  "truth_supported": 3,
  "recall_over_selected_truth": 0.5,
  "recall_over_all_truth35": 0.0857,
  "cves_supported": 3,
  "cve_recall_over_43": 0.0698,
  "supported_candidates_total": 3,
  "non_truth_supported": 0,
  "precision_relative_nvd": 1.0,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 2.8,
  "mean_tool_calls": 8.4,
  "total_model_requests": 56,
  "total_tokens": 486188,
  "total_seconds_wall": 679.9,
  "truth_supported_names": [
    "R7WebsSecurityHandler",
    "formSetCfm",
    "formWriteFacMac"
  ],
  "truth_missed_names": [
    "formQuickIndex",
    "fromAdvSetLanip",
    "fromWizardHandle"
  ],
  "non_truth_supported_cases": [],
  "negative_hit_cases": []
}
```

## Per candidate

| name | address | truth | neg | supported | status | review | rounds/tools | tokens | seconds |
|---|---|---|---|---|---|---|---|---:|---:|
| sub_109B4 | 0x109b4 |  |  |  | completed | insufficient_evidence | 2/7 | 12650 | 28.9 |
| sub_2A6F0 | 0x2a6f0 |  |  |  | completed | insufficient_evidence | 2/6 | 11642 | 24.0 |
| R7WebsSecurityHandler | 0x2f240 | Y |  | ✓ | completed | supported | 4/11 | 49382 | 44.7 |
| sub_36B3C | 0x36b3c |  |  |  | completed | insufficient_evidence | 4/9 | 28089 | 28.0 |
| cmpPolicyFile | 0x393cc |  |  |  | completed | insufficient_evidence | 2/6 | 13243 | 23.7 |
| sub_3D358 | 0x3d358 |  |  |  | completed | insufficient_evidence | 2/7 | 13271 | 26.2 |
| mNatGetStatic | 0x43d18 |  |  |  | completed | insufficient_evidence | 2/7 | 13376 | 30.7 |
| aspmGetIPRate | 0x44210 |  |  |  | completed | insufficient_evidence | 3/9 | 20261 | 29.8 |
| formMfgTest | 0x44624 |  | Y |  | completed | insufficient_evidence | 3/7 | 18185 | 26.3 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 3/8 | 31198 | 29.5 |
| aspGetifnlist | 0x44e3c |  |  |  | completed | insufficient_evidence | 3/9 | 19188 | 31.5 |
| formWriteFacMac | 0x45040 | Y |  | ✓ | completed | supported | 2/7 | 11775 | 25.6 |
| aspTendaGetStatus | 0x46928 |  |  |  | budget_exhausted | insufficient_evidence | 4/12 | 44338 | 64.5 |
| formTendaModelStatus | 0x4eed0 |  |  |  | completed | insufficient_evidence | 3/10 | 21830 | 28.3 |
| TendaTelnet | 0x4f6c4 |  |  |  | completed | insufficient_evidence | 2/7 | 11668 | 30.3 |
| formQuickIndex | 0x4fd88 | Y |  |  | completed | insufficient_evidence | 3/7 | 23001 | 38.8 |
| fromWizardHandle | 0x5025c | Y |  |  | completed | insufficient_evidence | 2/6 | 22871 | 41.2 |
| fromAdvSetLanip | 0x53014 | Y |  |  | budget_exhausted | insufficient_evidence | 4/11 | 50798 | 36.0 |
| formAdvGetLanIp | 0x5425c |  |  |  | completed | insufficient_evidence | 3/11 | 36973 | 42.6 |
| formGetSysInfo | 0x55878 |  |  |  | completed | insufficient_evidence | 3/11 | 32449 | 49.3 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth35 is a lower-bound projection.

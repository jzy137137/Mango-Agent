# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 21:35:47
- label: `blind-ranked-ac20-ghidra`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 69,
  "truth_in_selected": 13,
  "negatives_in_selected": 3,
  "processed": 69,
  "prefiltered_candidates": 51,
  "api_processed": 18,
  "completed": 15,
  "model_error": 0,
  "truth_supported": 7,
  "truth_in_processed": 13,
  "recall_over_processed_truth": 0.5385,
  "truth_n": 19,
  "cve_n": 19,
  "recall_over_selected_truth": 0.5385,
  "recall_over_all_truth": 0.3684,
  "recall_over_all_truth35": null,
  "cves_supported": 7,
  "cve_recall_over_all": 0.3684,
  "cve_recall_over_43": null,
  "supported_candidates_total": 10,
  "non_truth_supported": 3,
  "precision_relative_nvd": 0.7,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 0.78,
  "mean_tool_calls": 2.03,
  "total_model_requests": 55,
  "total_tokens": 552862,
  "total_seconds_wall": 185.6,
  "truth_supported_names": [
    "GetParentControlInfo",
    "formSetFirewallCfg",
    "fromSetRouteStatic",
    "fromSetWifiGusetBasic",
    "saveParentControlInfo",
    "setSchedWifi",
    "setSmartPowerManagement"
  ],
  "truth_missed_names": [
    "TendaTelnet",
    "formSetPPTPServer",
    "formSetPPTPUserList",
    "form_fast_setting_wifi_set",
    "fromAdvSetMacMtuWan",
    "fromSetWirelessRepeat"
  ],
  "non_truth_supported_cases": [
    {
      "name": "R7WebsSecurityHandler",
      "address": "0x435150",
      "titles": [
        {
          "address": "0x435150",
          "title": "R7WebsSecurityHandler 中请求参数到 strcpy 栈缓冲区溢出的静态风险"
        }
      ]
    },
    {
      "name": "formSetVirtualSer",
      "address": "0x481b1c",
      "titles": [
        {
          "address": "0x481b1c",
          "title": "formSetVirtualSer 请求参数 list 经 save_virtualser_data 无界 sscanf/sprintf 写入固定栈缓冲区，存在缓冲区溢出风险假设"
        }
      ]
    },
    {
      "name": "FUN_0048c1d8",
      "address": "0x48c1d8",
      "titles": [
        {
          "address": "0x48c1d8",
          "title": "请求参数 dips 未经验证写入固定栈缓冲 local_3c，存在缓冲区溢出静态风险"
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
| getSchedWifi | 0x461600 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| setSchedWifi | 0x461ee8 | Y |  | ✓ | completed | supported | 2/7 | 15677 | 9.1 |
| formGetPPTPServer | 0x479a3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x481cb4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetFirewallCfg | 0x4874d0 | Y |  | ✓ | completed | supported | 2/6 | 13357 | 8.4 |
| fromGetIpMacBind | 0x48dab8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x435150 |  |  | FP | completed | supported | 4/9 | 47477 | 9.9 |
| form_fast_setting_internet_set | 0x441264 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x464708 | Y |  | ✓ | completed | supported | 3/6 | 19501 | 7.7 |
| fromGetWifiGusetBasic | 0x465898 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0x46d4ec |  |  |  | budget_exhausted | insufficient_evidence | 4/9 | 78680 | 21.0 |
| formDelMacfilterRule | 0x46f094 |  |  |  | budget_exhausted | insufficient_evidence | 4/10 | 49494 | 19.2 |
| GetParentControlInfo | 0x47345c | Y |  | ✓ | completed | supported | 2/6 | 17113 | 8.5 |
| delParentControlOneInfo | 0x4768a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x47760c |  |  |  | completed | insufficient_evidence | 4/9 | 39627 | 13.1 |
| getSmartPowerManagement | 0x4857a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| setSmartPowerManagement | 0x486024 | Y |  | ✓ | completed | supported | 2/7 | 15838 | 9.4 |
| formGetFirewallCfg | 0x48777c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetSysTime | 0x496a28 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x498798 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetQosBand | 0x4a71c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fileInWebroot | 0x42e008 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_get | 0x440608 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x44090c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetProduct | 0x4418c0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x442148 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetMacMtuWan | 0x44deec | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBasicSet | 0x4527bc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiRadioSet | 0x4554a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x456704 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0x456dc4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiAntijamSet | 0x457758 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x45a94c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWirelessRepeat | 0x45d628 | Y |  |  | completed | insufficient_evidence | 2/6 | 16085 | 5.9 |
| fromGetWirelessRepeat | 0x45ea9c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formStartWifiWps | 0x45ef00 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetWifiWps | 0x45f7ac |  |  |  | completed | insufficient_evidence | 2/7 | 13298 | 9.3 |
| fromsetApModeCfg | 0x462430 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| saveParentControlInfo | 0x475860 | Y |  | ✓ | completed | supported | 4/10 | 41969 | 9.8 |
| formSetPPTPServer | 0x478690 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetPPTPUserList | 0x479714 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetPPTPClient | 0x47b814 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPPTPClient | 0x47bdd4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVpnStatus | 0x47cfd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mDMZSetCfg | 0x480dd0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetVirtualSer | 0x481b1c |  |  | FP | completed | supported | 4/9 | 38853 | 12.4 |
| fromSetRouteStatic | 0x482e70 | Y |  | ✓ | completed | supported | 4/8 | 38796 | 12.8 |
| formSetSchedLed | 0x484e40 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSchedLed | 0x48508c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x487ac0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x488648 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x488bf0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetLanip | 0x48a0b8 |  |  |  | budget_exhausted | insufficient_evidence | 4/10 | 57396 | 5.2 |
| formAdvGetLanIp | 0x48ad40 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0048c1d8 | 0x48c1d8 |  |  | FP | completed | supported | 2/6 | 14004 | 8.0 |
| fromSetIpMacBind | 0x48ea68 |  |  |  | completed | insufficient_evidence | 2/6 | 15981 | 5.6 |
| formSetSafeWanWebMan | 0x48efb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolChangePwd | 0x48fb4c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00495a70 | 0x495a70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRebootTimer | 0x497690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x4a2384 |  |  |  | completed | insufficient_evidence | 3/9 | 19716 | 10.3 |
| formGetRouterStatus | 0x4a3a08 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x4a5298 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetDeviceName | 0x4a56a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x4a84cc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetParentCtrlList | 0x4a981c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaAte | 0x4aa490 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetIPv6status | 0x4ac4a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIPv6status | 0x4b2ee0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

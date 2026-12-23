# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 23:13:58
- label: `blind-ranked-ac20-ghidra-rule-denoise`
- binary: `D:\chatgpt\ac20-reference\squashfs-root\bin\httpd` (sha `6887f4676af57e8e...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 121,
  "truth_in_selected": 15,
  "negatives_in_selected": 4,
  "processed": 121,
  "prefiltered_candidates": 95,
  "api_processed": 26,
  "completed": 24,
  "model_error": 0,
  "truth_supported": 14,
  "truth_in_processed": 15,
  "recall_over_processed_truth": 0.9333,
  "truth_n": 19,
  "cve_n": 19,
  "recall_over_selected_truth": 0.9333,
  "recall_over_all_truth": 0.7368,
  "recall_over_all_truth35": null,
  "cves_supported": 14,
  "cve_recall_over_all": 0.7368,
  "cve_recall_over_43": null,
  "supported_candidates_total": 24,
  "non_truth_supported": 10,
  "precision_relative_nvd": 0.5833,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 0.46,
  "mean_tool_calls": 1.29,
  "total_model_requests": 56,
  "total_tokens": 364097,
  "total_seconds_wall": 36.4,
  "truth_supported_names": [
    "GetParentControlInfo",
    "formSetFirewallCfg",
    "formSetPPTPServer",
    "formSetPPTPUserList",
    "formSetRebootTimer",
    "form_fast_setting_wifi_set",
    "fromAdvSetMacMtuWan",
    "fromSetRouteStatic",
    "fromSetSysTime",
    "fromSetWifiGusetBasic",
    "fromSetWirelessRepeat",
    "saveParentControlInfo",
    "setSchedWifi",
    "setSmartPowerManagement"
  ],
  "truth_missed_names": [
    "TendaTelnet"
  ],
  "non_truth_supported_cases": [
    {
      "name": "R7WebsSecurityHandler",
      "address": "0x435150",
      "titles": [
        {
          "address": "0x435150",
          "title": "rule-mock: chain exists for reachable handler R7WebsSecurityHandler"
        }
      ]
    },
    {
      "name": "formSetParentControlEnable",
      "address": "0x47760c",
      "titles": [
        {
          "address": "0x47760c",
          "title": "rule-mock: chain exists for reachable handler formSetParentControlEnable"
        }
      ]
    },
    {
      "name": "formSetWifiWps",
      "address": "0x45f7ac",
      "titles": [
        {
          "address": "0x45f7ac",
          "title": "rule-mock: chain exists for reachable handler formSetWifiWps"
        }
      ]
    },
    {
      "name": "formSetVirtualSer",
      "address": "0x481b1c",
      "titles": [
        {
          "address": "0x481b1c",
          "title": "rule-mock: chain exists for reachable handler formSetVirtualSer"
        }
      ]
    },
    {
      "name": "fromAdvSetLanip",
      "address": "0x48a0b8",
      "titles": [
        {
          "address": "0x48a0b8",
          "title": "rule-mock: chain exists for reachable handler fromAdvSetLanip"
        }
      ]
    },
    {
      "name": "FUN_0048c1d8",
      "address": "0x48c1d8",
      "titles": [
        {
          "address": "0x48c1d8",
          "title": "rule-mock: chain exists for reachable handler FUN_0048c1d8"
        }
      ]
    },
    {
      "name": "fromSetIpMacBind",
      "address": "0x48ea68",
      "titles": [
        {
          "address": "0x48ea68",
          "title": "rule-mock: chain exists for reachable handler fromSetIpMacBind"
        }
      ]
    },
    {
      "name": "DownloadFlash",
      "address": "0x49575c",
      "titles": [
        {
          "address": "0x49575c",
          "title": "rule-mock: chain exists for reachable handler DownloadFlash"
        }
      ]
    },
    {
      "name": "formsetNotUpgrade",
      "address": "0x4a2384",
      "titles": [
        {
          "address": "0x4a2384",
          "title": "rule-mock: chain exists for reachable handler formsetNotUpgrade"
        }
      ]
    },
    {
      "name": "formWanParameterSetting",
      "address": "0x447978",
      "titles": [
        {
          "address": "0x447978",
          "title": "rule-mock: chain exists for reachable handler formWanParameterSetting"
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
| setSchedWifi | 0x461ee8 | Y |  | ✓ | completed | supported | 2/6 | 12845 | 1.4 |
| formGetPPTPServer | 0x479a3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x481cb4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetFirewallCfg | 0x4874d0 | Y |  | ✓ | completed | supported | 2/6 | 11263 | 1.4 |
| fromGetIpMacBind | 0x48dab8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x435150 |  |  | FP | completed | supported | 2/6 | 15455 | 1.4 |
| form_fast_setting_internet_set | 0x441264 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x464708 | Y |  | ✓ | completed | supported | 2/6 | 11812 | 1.4 |
| fromGetWifiGusetBasic | 0x465898 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0x46d4ec |  |  |  | budget_exhausted | insufficient_evidence | 4/6 | 35717 | 1.6 |
| formDelMacfilterRule | 0x46f094 |  |  |  | budget_exhausted | insufficient_evidence | 4/6 | 31808 | 1.5 |
| GetParentControlInfo | 0x47345c | Y |  | ✓ | completed | supported | 2/6 | 12914 | 1.4 |
| delParentControlOneInfo | 0x4768a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x47760c |  |  | FP | completed | supported | 2/6 | 13482 | 1.4 |
| getSmartPowerManagement | 0x4857a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| setSmartPowerManagement | 0x486024 | Y |  | ✓ | completed | supported | 2/6 | 13078 | 1.4 |
| formGetFirewallCfg | 0x48777c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| upgrade | 0x492d58 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| UploadCfg | 0x4931ec |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetSysTime | 0x496a28 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x498798 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetQosBand | 0x4a71c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fileInWebroot | 0x42e008 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_get | 0x440608 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x44090c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetProduct | 0x4418c0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x442148 | Y |  | ✓ | completed | supported | 2/6 | 13767 | 1.4 |
| fromAdvSetMacMtuWan | 0x44deec | Y |  | ✓ | completed | supported | 2/6 | 12212 | 1.4 |
| formWifiBasicSet | 0x4527bc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiRadioSet | 0x4554a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x456704 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0x456dc4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiAntijamSet | 0x457758 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x45a94c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWirelessRepeat | 0x45d628 | Y |  | ✓ | completed | supported | 2/6 | 12501 | 1.4 |
| fromGetWirelessRepeat | 0x45ea9c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formStartWifiWps | 0x45ef00 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetWifiWps | 0x45f7ac |  |  | FP | completed | supported | 2/6 | 10534 | 1.4 |
| fromsetApModeCfg | 0x462430 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| saveParentControlInfo | 0x475860 | Y |  | ✓ | completed | supported | 2/6 | 12985 | 1.5 |
| formSetPPTPServer | 0x478690 | Y |  | ✓ | completed | supported | 2/6 | 12828 | 1.4 |
| formSetPPTPUserList | 0x479714 | Y |  | ✓ | completed | supported | 2/6 | 12365 | 1.4 |
| formSetPPTPClient | 0x47b814 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPPTPClient | 0x47bdd4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVpnStatus | 0x47cfd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mDMZSetCfg | 0x480dd0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetVirtualSer | 0x481b1c |  |  | FP | completed | supported | 2/6 | 12038 | 1.4 |
| fromSetRouteStatic | 0x482e70 | Y |  | ✓ | completed | supported | 2/6 | 12050 | 1.4 |
| formSetSchedLed | 0x484e40 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSchedLed | 0x48508c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x487ac0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x488648 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x488bf0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetLanip | 0x48a0b8 |  |  | FP | completed | supported | 2/6 | 14751 | 1.4 |
| formAdvGetLanIp | 0x48ad40 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0048c1d8 | 0x48c1d8 |  |  | FP | completed | supported | 2/6 | 11147 | 1.4 |
| fromSetIpMacBind | 0x48ea68 |  |  | FP | completed | supported | 2/6 | 13059 | 1.4 |
| formSetSafeWanWebMan | 0x48efb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolChangePwd | 0x48fb4c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| DownloadCfg | 0x493dbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| DownloadFlash | 0x49575c |  |  | FP | completed | supported | 2/6 | 10532 | 1.3 |
| FUN_00495a70 | 0x495a70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRebootTimer | 0x497690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x4a2384 |  |  | FP | completed | supported | 2/6 | 10109 | 1.3 |
| formGetRouterStatus | 0x4a3a08 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x4a5298 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetDeviceName | 0x4a56a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x4a84cc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetParentCtrlList | 0x4a981c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaAte | 0x4aa490 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetIPv6status | 0x4ac4a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIPv6status | 0x4b2ee0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| checkHttpRequestUrl | 0x42e27c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetLoginInfo | 0x434430 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formExit | 0x434794 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetCharset | 0x43e8e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| asp_error_message | 0x43e9f4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| asp_error_redirect_url | 0x43ea64 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_get | 0x43f7a8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_SyncAccount_get | 0x442974 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWanParameterSetting | 0x447978 |  |  | FP | completed | supported | 2/6 | 10382 | 1.4 |
| formGetWanParameter | 0x449918 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvGetMacMtuWan | 0x44eae0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBasicGet | 0x44fec4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiRadioGet | 0x453e3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerGet | 0x455814 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingGet | 0x456ac0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiAntijamGet | 0x456ff4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWrlStatus | 0x4590f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWifiWps | 0x45fe3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromgetApModeCfg | 0x462c0c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetMacFilterCfg | 0x4666b0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetMacFilterCfg | 0x468f10 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetMacfilterRuleList | 0x470ac8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formgetPptpOnlineClient | 0x47aa68 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mDMZGetCfg | 0x481078 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouteStatic | 0x484840 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIptv | 0x486924 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetIptv | 0x486e40 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_usb_get | 0x488a10 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUpnpLists | 0x48906c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSafeWanWebMan | 0x48f2a0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolReboot | 0x48f6a0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetRebootStatus | 0x48f71c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolRestoreSet | 0x48f960 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| SysToolpassword | 0x48fa00 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolSetUpgrade | 0x48fec0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolGetUpgrade | 0x48ff84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolsInfo | 0x490120 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_004902c0 | 0x4902c0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysLog | 0x490894 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetSysTime | 0x496834 | Y |  | ✓ | completed | supported | 2/6 | 12122 | 1.3 |
| formSetRebootTimer | 0x4972dc | Y |  | ✓ | completed | supported | 2/6 | 12341 | 1.3 |
| TendaConsoleSwitchOpen | 0x4988ec |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaConsoleSwitchClose | 0x4989a0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formNotNowUpgrade | 0x49aa28 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSystemStatus | 0x49e974 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysStatus | 0x4a5fd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetAdvanceStatus | 0x4a6588 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetHomeLink | 0x4aa148 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

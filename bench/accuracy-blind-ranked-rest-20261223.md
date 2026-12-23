# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 16:08:01
- label: `blind-ranked-rest`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=20, limit=106
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 106,
  "truth_in_selected": 29,
  "negatives_in_selected": 3,
  "processed": 106,
  "completed": 59,
  "model_error": 45,
  "truth_supported": 15,
  "recall_over_selected_truth": 0.5172,
  "recall_over_all_truth35": 0.4286,
  "cves_supported": 22,
  "cve_recall_over_43": 0.5116,
  "supported_candidates_total": 17,
  "non_truth_supported": 2,
  "precision_relative_nvd": 0.8824,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 1.83,
  "mean_tool_calls": 6.94,
  "total_model_requests": 240,
  "total_tokens": 1871727,
  "total_seconds_wall": 2676.4,
  "truth_supported_names": [
    "GetParentControlInfo",
    "formSetClientState",
    "formSetQosBand",
    "formSetSpeedWan",
    "formSetVirtualSer",
    "formWifiBasicSet",
    "form_fast_setting_wifi_set",
    "fromAddressNat",
    "fromDhcpListClient",
    "fromNatStaticSetting",
    "fromSetIpMacBind",
    "fromSetRouteStatic",
    "fromSetSysTime",
    "saveParentControlInfo",
    "setSchedWifi"
  ],
  "truth_missed_names": [
    "addWifiMacFilter",
    "formExpandDlnaFile",
    "formSetDeviceName",
    "formSetFirewallCfg",
    "formSetIptv",
    "formSetPPTPServer",
    "formSetPPTPUserList",
    "formSetSafeWanWebMan",
    "formSetSambaConf",
    "formWifiWpsOOB",
    "formWifiWpsStart",
    "formsetUsbUnload",
    "fromSetWirelessRepeat",
    "setSmartPowerManagement"
  ],
  "non_truth_supported_cases": [
    {
      "name": "delParentControlOneInfo",
      "address": "0x86a18",
      "titles": [
        {
          "address": "0x86a18",
          "title": "delParentControlOneInfo 中基于配置值的 sprintf/sscanf 无显式长度校验（缓冲区边界风险假设）"
        }
      ]
    },
    {
      "name": "formSetParentControlEnable",
      "address": "0x87564",
      "titles": [
        {
          "address": "0x87564",
          "title": "formSetParentControlEnable 请求参数流入 printf/sprintf 的潜在溢出风险"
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
| formGetWanStatus | 0x55ea4 |  |  |  | completed | insufficient_evidence | 3/8 | 20552 | 31.9 |
| fromSysStatusHandle | 0x560d0 |  |  |  | completed | contradicted | 2/7 | 13578 | 27.2 |
| formGetWanStatistic | 0x562a4 |  |  |  | completed | insufficient_evidence | 3/11 | 38076 | 51.4 |
| formGetAllWanInfo | 0x56584 |  |  |  | completed | insufficient_evidence | 2/7 | 14134 | 29.5 |
| formGetPortStatus | 0x56a74 |  |  |  | completed | insufficient_evidence | 3/9 | 37094 | 59.3 |
| formGetSystemStatus | 0x57f84 |  |  |  | completed | insufficient_evidence | 4/12 | 49592 | 55.4 |
| formsetNotUpgrade | 0x5d4dc |  |  |  | completed | insufficient_evidence | 3/9 | 19348 | 31.9 |
| formGetRouterStatus | 0x5d688 |  |  |  | completed | insufficient_evidence | 3/11 | 37709 | 61.7 |
| formGetOnlineList | 0x5ee18 |  |  |  | completed | insufficient_evidence | 4/12 | 49526 | 57.4 |
| formGetDeviceDetail | 0x60324 |  |  |  | completed | insufficient_evidence | 3/11 | 36169 | 49.3 |
| formSetDeviceName | 0x6100c | Y |  |  | budget_exhausted | insufficient_evidence | 4/9 | 39043 | 38.1 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 3/8 | 27521 | 31.4 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 2/7 | 13850 | 27.8 |
| formSetQosBand | 0x6291c | Y |  | ✓ | completed | supported | 3/11 | 31322 | 33.4 |
| formGetQosBand | 0x62c1c |  |  |  | completed | insufficient_evidence | 4/12 | 50594 | 55.3 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | completed | insufficient_evidence | 4/12 | 49558 | 56.5 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | completed | insufficient_evidence | 3/11 | 22754 | 40.4 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | completed | insufficient_evidence | 4/12 | 42984 | 42.8 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | completed | insufficient_evidence | 3/9 | 20098 | 27.5 |
| form_fast_setting_internet_set | 0x66814 |  |  |  | completed | insufficient_evidence | 3/10 | 26241 | 33.8 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 3/10 | 30263 | 33.3 |
| GetProduct | 0x67690 |  |  |  | completed | insufficient_evidence | 4/12 | 32901 | 33.5 |
| formGetWanParameter | 0x71958 |  | Y |  | completed | insufficient_evidence | 4/12 | 49326 | 45.4 |
| getAdvanceStatus | 0x727e0 |  |  |  | completed | insufficient_evidence | 2/6 | 22678 | 39.6 |
| fromAdvSetMacMtuWan | 0x744f4 |  |  |  | completed | insufficient_evidence | 3/11 | 28416 | 33.0 |
| formSetSafeWanWebMan | 0x74f60 | Y |  |  | budget_exhausted | insufficient_evidence | 4/11 | 26749 | 27.5 |
| mDMZSetCfg | 0x755a4 |  |  |  | completed | insufficient_evidence | 3/9 | 19967 | 33.2 |
| formSetVirtualSer | 0x76a4c | Y |  | ✓ | completed | supported | 3/9 | 32103 | 37.4 |
| formGetVirtualSer | 0x76b6c |  |  |  | completed | insufficient_evidence | 4/12 | 39858 | 50.8 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 3/8 | 21266 | 32.4 |
| formNatSet | 0x771e8 |  |  |  | completed | contradicted | 3/7 | 19504 | 38.9 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | completed | insufficient_evidence | 4/12 | 32873 | 39.4 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | completed | insufficient_evidence | 4/12 | 39359 | 48.7 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 4/10 | 39095 | 36.9 |
| formGetRouteStatic | 0x78aa0 |  |  |  | completed | insufficient_evidence | 4/12 | 49870 | 59.4 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 4/10 | 29876 | 34.6 |
| fromSysToolChangePwd | 0x7a5dc |  |  |  | completed | insufficient_evidence | 2/7 | 13561 | 32.0 |
| formSetAutoQosInfo | 0x80160 |  |  |  | completed | insufficient_evidence | 3/10 | 19405 | 42.0 |
| GetParentControlInfo | 0x835ec | Y |  | ✓ | completed | supported | 3/10 | 29044 | 51.9 |
| saveParentControlInfo | 0x856d4 | Y |  | ✓ | completed | supported | 3/10 | 37522 | 43.4 |
| getParentControlAllInfo | 0x86530 |  |  |  | completed | insufficient_evidence | 4/12 | 44650 | 62.6 |
| delParentControlOneInfo | 0x86a18 |  |  | FP | completed | supported | 3/9 | 25522 | 38.4 |
| formSetParentControlEnable | 0x87564 |  |  | FP | completed | supported | 2/6 | 16286 | 31.6 |
| formSetUpnp | 0x87b30 |  |  |  | completed | insufficient_evidence | 3/10 | 19125 | 33.1 |
| fromDhcpSetSer | 0x87f2c |  |  |  | completed | insufficient_evidence | 2/7 | 13453 | 31.0 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/7 | 13504 | 29.6 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | completed | insufficient_evidence | 4/11 | 38490 | 61.0 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | completed | insufficient_evidence | 4/12 | 49754 | 58.9 |
| fromSetIpMacBind | 0x8ac68 | Y |  | ✓ | completed | supported | 3/8 | 33294 | 36.5 |
| fromSysToolTime | 0x8b34c |  |  |  | completed | insufficient_evidence | 2/7 | 14728 | 31.8 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/7 | 16658 | 35.0 |
| fromGetSysTime | 0x8bdac |  |  |  | completed | insufficient_evidence | 4/12 | 39958 | 53.5 |
| getDnsCheck | 0x8c418 |  |  |  | completed | insufficient_evidence | 4/12 | 41050 | 58.7 |
| add_white_node | 0x8c7d8 |  |  |  | completed | contradicted | 2/7 | 14796 | 33.7 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 3/10 | 33941 | 38.9 |
| getSchedWifi | 0x8d754 |  |  |  | completed | insufficient_evidence | 2/7 | 19312 | 50.1 |
| formGetSchedLed | 0x8e4b4 |  |  |  | completed | insufficient_evidence | 3/11 | 29083 | 44.7 |
| formBulletinSet | 0x8e940 |  |  |  | completed | insufficient_evidence | 4/12 | 28315 | 39.8 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | completed | insufficient_evidence | 3/11 | 32109 | 55.1 |
| formWifiBasicSet | 0x911b4 | Y |  | ✓ | completed | supported | 4/12 | 51629 | 43.2 |
| formWifiApScan | 0x92f60 |  |  |  | completed | insufficient_evidence | 3/9 | 35949 | 52.3 |
| initWifiMacFilter | 0x94dcc |  |  |  | model_error | - | 1/7 | 6742 | 49.1 |
| addWifiMacFilter | 0x955ec | Y |  |  | model_error | - | 0/3 | 0 | 1.6 |
| delWifiMacFilter | 0x95a24 |  |  |  | model_error | - | 0/3 | 0 | 1.8 |
| formWifiMacFilterGet | 0x95e5c |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formWifiMacFilterSet | 0x963f4 |  |  |  | model_error | - | 0/3 | 0 | 1.5 |
| formWifiRadioSet | 0x971fc |  |  |  | model_error | - | 0/3 | 0 | 1.5 |
| formWifiPowerSet | 0x98070 |  |  |  | model_error | - | 0/3 | 0 | 1.5 |
| formWifiStatisticClear | 0x98f3c |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formWifiWpsStart | 0x9a42c | Y |  |  | model_error | - | 0/3 | 0 | 2.1 |
| formWifiWpsOOB | 0x9b798 | Y |  |  | model_error | - | 0/3 | 0 | 2.0 |
| formSetWifiWps | 0x9c0e8 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formStartWifiWps | 0x9c2bc |  | Y |  | model_error | - | 0/3 | 0 | 1.7 |
| fromSetWifiGusetBasic | 0x9f840 |  |  |  | model_error | - | 0/3 | 0 | 1.7 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | model_error | - | 0/3 | 0 | 1.7 |
| fromsetApModeCfg | 0xa0cac |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| fromSetWirelessRepeat | 0xa1258 | Y |  |  | model_error | - | 0/3 | 0 | 1.5 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | model_error | - | 0/3 | 0 | 1.7 |
| fromGetWrlStatus | 0xa4328 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | model_error | - | 0/3 | 0 | 1.6 |
| formSetSambaConf | 0xa5380 | Y |  |  | model_error | - | 0/3 | 0 | 1.7 |
| formsetUsbUnload | 0xa66e8 | Y |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formGetUsbCfg | 0xa67a4 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formSetFirewallCfg | 0xac4d0 | Y |  |  | model_error | - | 0/3 | 0 | 2.0 |
| formGetFirewallCfg | 0xad170 |  |  |  | model_error | - | 0/3 | 0 | 2.0 |
| formSetIptv | 0xb032c | Y |  |  | model_error | - | 0/3 | 0 | 1.6 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formExpandDlnaFile | 0xb1984 | Y |  |  | model_error | - | 0/3 | 0 | 1.8 |
| formDLNAserver | 0xb1fdc |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formSetRebootTimer | 0xb2584 |  |  |  | model_error | - | 0/3 | 0 | 1.5 |
| formGetRebootTimer | 0xb29c4 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| getSmartPowerManagement | 0xb2eac |  |  |  | model_error | - | 0/3 | 0 | 1.5 |
| setSmartPowerManagement | 0xb3770 | Y |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formSetPPTPServer | 0xb713c | Y |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formSetPPTPUserList | 0xb77c4 | Y |  |  | model_error | - | 0/3 | 0 | 1.5 |
| formGetPPTPServer | 0xb8578 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | model_error | - | 0/3 | 0 | 2.0 |
| formSetPPTPClient | 0xb9988 |  |  |  | model_error | - | 0/3 | 0 | 1.5 |
| formGetPPTPClient | 0xba118 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formGetVpnStatus | 0xbb164 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formAddMacfilterRule | 0xc3548 |  |  |  | model_error | - | 0/3 | 0 | 1.6 |
| formDelMacfilterRule | 0xc4be8 |  |  |  | model_error | - | 0/3 | 0 | 1.5 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth35 is a lower-bound projection.

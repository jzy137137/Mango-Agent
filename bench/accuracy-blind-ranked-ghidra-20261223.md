# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 19:55:45
- label: `blind-ranked-ghidra`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 125,
  "truth_in_selected": 35,
  "negatives_in_selected": 4,
  "processed": 125,
  "prefiltered_candidates": 73,
  "api_processed": 52,
  "completed": 51,
  "model_error": 0,
  "truth_supported": 32,
  "truth_in_processed": 35,
  "recall_over_processed_truth": 0.9143,
  "recall_over_selected_truth": 0.9143,
  "recall_over_all_truth35": 0.9143,
  "cves_supported": 40,
  "cve_recall_over_43": 0.9302,
  "supported_candidates_total": 38,
  "non_truth_supported": 6,
  "precision_relative_nvd": 0.8421,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 1.11,
  "mean_tool_calls": 3.47,
  "total_model_requests": 139,
  "total_tokens": 1279840,
  "total_seconds_wall": 557.2,
  "truth_supported_names": [
    "GetParentControlInfo",
    "R7WebsSecurityHandler",
    "addWifiMacFilter",
    "formExpandDlnaFile",
    "formSetCfm",
    "formSetClientState",
    "formSetDeviceName",
    "formSetFirewallCfg",
    "formSetIptv",
    "formSetPPTPServer",
    "formSetPPTPUserList",
    "formSetQosBand",
    "formSetSambaConf",
    "formSetSpeedWan",
    "formSetVirtualSer",
    "formWifiBasicSet",
    "formWifiWpsOOB",
    "formWifiWpsStart",
    "formWriteFacMac",
    "form_fast_setting_wifi_set",
    "formsetUsbUnload",
    "fromAddressNat",
    "fromAdvSetLanip",
    "fromDhcpListClient",
    "fromNatStaticSetting",
    "fromSetIpMacBind",
    "fromSetSysTime",
    "fromSetWirelessRepeat",
    "fromWizardHandle",
    "saveParentControlInfo",
    "setSchedWifi",
    "setSmartPowerManagement"
  ],
  "truth_missed_names": [
    "formQuickIndex",
    "formSetSafeWanWebMan",
    "fromSetRouteStatic"
  ],
  "non_truth_supported_cases": [
    {
      "name": "form_fast_setting_internet_set",
      "address": "0x66814",
      "titles": [
        {
          "address": "0x66814",
          "title": "form_fast_setting_internet_set 中请求参数 mac 经 cloneType==2 分支进入 printf 的静态风险"
        }
      ]
    },
    {
      "name": "formSetParentControlEnable",
      "address": "0x87564",
      "titles": [
        {
          "address": "0x87564",
          "title": "formSetParentControlEnable 请求参数进入受限栈缓冲区与无宽度 sscanf/sprintf 链"
        }
      ]
    },
    {
      "name": "formsetNotUpgrade",
      "address": "0x5d4dc",
      "titles": [
        {
          "address": "0x5d4dc",
          "title": "formsetNotUpgrade 通过未验证边界的 GetValue 向 128 字节栈缓冲区写入配置值，存在栈缓冲区溢出假设"
        }
      ]
    },
    {
      "name": "fromSysToolChangePwd",
      "address": "0x7a5dc",
      "titles": [
        {
          "address": "0x7a5dc",
          "title": "fromSysToolChangePwd 将请求参数 SYSOPS 作为 printf 格式串使用"
        }
      ]
    },
    {
      "name": "formWifiMacFilterSet",
      "address": "0x963f4",
      "titles": [
        {
          "address": "0x963f4",
          "title": "formWifiMacFilterSet 请求参数 ssid_index 未做长度校验即格式化写入 8 字节栈缓冲区，存在潜在缓冲区溢出"
        }
      ]
    },
    {
      "name": "formDLNAserver",
      "address": "0xb1fdc",
      "titles": [
        {
          "address": "0xb1fdc",
          "title": "formDLNAserver 中 scanList 请求字段经 strtok 后无界写入栈缓冲区 acStack_116c"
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
| formSetFirewallCfg | 0xac4d0 | Y |  | ✓ | completed | supported | 3/8 | 36011 | 8.0 |
| formSetPPTPUserList | 0xb77c4 | Y |  | ✓ | completed | supported | 3/9 | 35894 | 10.6 |
| aspTendaGetStatus | 0x46928 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x4f6c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouterStatus | 0x5d688 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x62c1c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 2/7 | 19669 | 10.4 |
| saveParentControlInfo | 0x856d4 | Y |  | ✓ | completed | supported | 3/10 | 36981 | 14.6 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetIpMacBind | 0x8ac68 | Y |  | ✓ | completed | supported | 3/9 | 34366 | 10.5 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/7 | 15562 | 9.2 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 3/7 | 27740 | 6.4 |
| formWifiBasicSet | 0x911b4 | Y |  | ✓ | completed | supported | 3/7 | 37761 | 14.3 |
| fromSetWirelessRepeat | 0xa1258 | Y |  | ✓ | completed | supported | 3/9 | 33085 | 11.6 |
| setSmartPowerManagement | 0xb3770 | Y |  | ✓ | completed | supported | 2/7 | 16480 | 8.7 |
| formGetPPTPServer | 0xb8578 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x2f240 | Y |  | ✓ | completed | supported | 2/7 | 22790 | 10.8 |
| FUN_0003e61c | 0x3e61c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysStatusHandle | 0x560d0 |  |  |  | completed | insufficient_evidence | 2/7 | 12877 | 8.7 |
| formGetAllWanInfo | 0x56584 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPortStatus | 0x56a74 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSystemStatus | 0x57f84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x5ee18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDeviceDetail | 0x60324 |  |  |  | completed | insufficient_evidence | 2/7 | 20545 | 10.2 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 3/9 | 29497 | 12.0 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 3/10 | 21837 | 9.6 |
| formSetQosBand | 0x6291c | Y |  | ✓ | completed | supported | 3/9 | 32789 | 12.1 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_internet_set | 0x66814 |  |  | FP | completed | supported | 3/11 | 28445 | 10.2 |
| GetProduct | 0x67690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x76b6c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouteStatic | 0x78aa0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetAutoQosInfo | 0x80160 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| GetParentControlInfo | 0x835ec | Y |  | ✓ | completed | supported | 2/7 | 13600 | 8.6 |
| delParentControlOneInfo | 0x86a18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x87564 |  |  | FP | completed | supported | 2/7 | 17804 | 9.4 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/7 | 13915 | 9.6 |
| fromGetSysTime | 0x8bdac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSchedWifi | 0x8d754 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| initWifiMacFilter | 0x94dcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMacFilterGet | 0x95e5c |  |  |  | completed | insufficient_evidence | 3/10 | 24129 | 11.4 |
| formStartWifiWps | 0x9c2bc |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x9f840 |  |  |  | completed | insufficient_evidence | 2/6 | 19515 | 8.5 |
| fromsetApModeCfg | 0xa0cac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUsbCfg | 0xa67a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetFirewallCfg | 0xad170 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIptv | 0xb032c | Y |  | ✓ | completed | supported | 2/7 | 16934 | 9.0 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetRebootTimer | 0xb2584 |  |  |  | completed | insufficient_evidence | 2/7 | 17000 | 8.3 |
| formSetPPTPServer | 0xb713c | Y |  | ✓ | completed | supported | 2/7 | 16483 | 10.4 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0xc3548 |  |  |  | completed | contradicted | 4/12 | 52495 | 15.9 |
| formDelMacfilterRule | 0xc4be8 |  |  |  | completed | insufficient_evidence | 2/7 | 23787 | 11.2 |
| FUN_0002a6f0 | 0x2a6f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0003bcb0 | 0x3bcb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mNatGetStatic | 0x43d18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspmGetIPRate | 0x44210 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formMfgTest | 0x44624 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 3/9 | 30635 | 13.1 |
| aspGetifnlist | 0x44e3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWriteFacMac | 0x45040 | Y |  | ✓ | completed | supported | 4/12 | 26812 | 15.9 |
| formTendaModelStatus | 0x4eed0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formQuickIndex | 0x4fd88 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromWizardHandle | 0x5025c | Y |  | ✓ | completed | supported | 3/10 | 35522 | 9.4 |
| fromAdvSetLanip | 0x53014 | Y |  | ✓ | completed | supported | 4/12 | 50368 | 8.1 |
| formAdvGetLanIp | 0x5425c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysInfo | 0x55878 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanStatus | 0x55ea4 |  |  |  | completed | contradicted | 2/7 | 12960 | 10.9 |
| formGetWanStatistic | 0x562a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x5d4dc |  |  | FP | completed | supported | 3/9 | 20126 | 12.5 |
| formSetDeviceName | 0x6100c | Y |  | ✓ | completed | supported | 2/7 | 19373 | 6.3 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanParameter | 0x71958 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getAdvanceStatus | 0x727e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetMacMtuWan | 0x744f4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSafeWanWebMan | 0x74f60 | Y |  |  | completed | insufficient_evidence | 4/12 | 27316 | 13.3 |
| mDMZSetCfg | 0x755a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00075ac8 | 0x75ac8 |  |  |  | completed | insufficient_evidence | 2/7 | 13483 | 9.9 |
| formSetVirtualSer | 0x76a4c | Y |  | ✓ | completed | supported | 2/7 | 15672 | 9.9 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 2/7 | 12368 | 6.7 |
| formNatSet | 0x771e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetRouteStatic | 0x78784 | Y |  |  | budget_exhausted | insufficient_evidence | 4/7 | 46225 | 18.9 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 4/10 | 30819 | 13.7 |
| fromSysToolChangePwd | 0x7a5dc |  |  | FP | completed | supported | 2/7 | 15120 | 10.4 |
| getParentControlAllInfo | 0x86530 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x87b30 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromDhcpSetSer | 0x87f2c |  |  |  | completed | insufficient_evidence | 3/7 | 22809 | 17.4 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolTime | 0x8b34c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getDnsCheck | 0x8c418 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| add_white_node | 0x8c7d8 |  |  |  | completed | contradicted | 3/11 | 21687 | 12.3 |
| formGetSchedLed | 0x8e4b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formBulletinSet | 0x8e940 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x92f60 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| addWifiMacFilter | 0x955ec | Y |  | ✓ | completed | supported | 4/9 | 43602 | 13.1 |
| delWifiMacFilter | 0x95a24 |  |  |  | completed | contradicted | 2/7 | 15398 | 10.2 |
| formWifiMacFilterSet | 0x963f4 |  |  | FP | completed | supported | 3/11 | 30056 | 9.7 |
| formWifiRadioSet | 0x971fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x98070 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatisticClear | 0x98f3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiWpsStart | 0x9a42c | Y |  | ✓ | completed | supported | 2/7 | 13457 | 9.4 |
| formWifiWpsOOB | 0x9b798 | Y |  | ✓ | completed | supported | 2/7 | 14209 | 10.1 |
| formSetWifiWps | 0x9c0e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWrlStatus | 0xa4328 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSambaConf | 0xa5380 | Y |  | ✓ | completed | supported | 2/7 | 13260 | 6.7 |
| formsetUsbUnload | 0xa66e8 | Y |  | ✓ | completed | supported | 2/7 | 11793 | 6.5 |
| formExpandDlnaFile | 0xb1984 | Y |  | ✓ | completed | supported | 3/9 | 24206 | 9.7 |
| formDLNAserver | 0xb1fdc |  |  | FP | completed | supported | 4/12 | 34573 | 12.9 |
| formGetRebootTimer | 0xb29c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSmartPowerManagement | 0xb2eac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetPPTPClient | 0xb9988 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPPTPClient | 0xba118 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVpnStatus | 0xbb164 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth35 is a lower-bound projection.

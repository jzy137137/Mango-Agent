# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 23:02:11
- label: `blind-ranked-ghidra-handlers-helper`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 197,
  "truth_in_selected": 35,
  "negatives_in_selected": 4,
  "processed": 197,
  "prefiltered_candidates": 139,
  "api_processed": 58,
  "completed": 53,
  "model_error": 0,
  "truth_supported": 30,
  "truth_in_processed": 35,
  "recall_over_processed_truth": 0.8571,
  "truth_n": 35,
  "cve_n": 43,
  "recall_over_selected_truth": 0.8571,
  "recall_over_all_truth": 0.8571,
  "recall_over_all_truth35": 0.8571,
  "cves_supported": 38,
  "cve_recall_over_all": 0.8837,
  "cve_recall_over_43": 0.8837,
  "supported_candidates_total": 38,
  "non_truth_supported": 8,
  "precision_relative_nvd": 0.7895,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 0.87,
  "mean_tool_calls": 2.51,
  "total_model_requests": 173,
  "total_tokens": 1734393,
  "total_seconds_wall": 541.6,
  "truth_supported_names": [
    "GetParentControlInfo",
    "R7WebsSecurityHandler",
    "addWifiMacFilter",
    "formExpandDlnaFile",
    "formQuickIndex",
    "formSetCfm",
    "formSetClientState",
    "formSetDeviceName",
    "formSetFirewallCfg",
    "formSetIptv",
    "formSetPPTPServer",
    "formSetPPTPUserList",
    "formSetSambaConf",
    "formSetSpeedWan",
    "formWifiBasicSet",
    "formWifiWpsOOB",
    "formWifiWpsStart",
    "formWriteFacMac",
    "form_fast_setting_wifi_set",
    "formsetUsbUnload",
    "fromAddressNat",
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
    "formSetQosBand",
    "formSetSafeWanWebMan",
    "formSetVirtualSer",
    "fromAdvSetLanip",
    "fromSetRouteStatic"
  ],
  "non_truth_supported_cases": [
    {
      "name": "fromSysStatusHandle",
      "address": "0x560d0",
      "titles": [
        {
          "address": "0x560d0",
          "title": "fromSysStatusHandle 请求参数经整数转换进入命令/格式化 sink 的静态风险"
        }
      ]
    },
    {
      "name": "form_fast_setting_internet_set",
      "address": "0x66814",
      "titles": [
        {
          "address": "0x66814",
          "title": "form_fast_setting_internet_set 中请求参数 mac 直接进入 printf 可疑 sink（潜在缓冲区溢出/格式化风险）"
        }
      ]
    },
    {
      "name": "formsetNotUpgrade",
      "address": "0x5d4dc",
      "titles": [
        {
          "address": "0x5d4dc",
          "title": "formsetNotUpgrade 中请求派生值进入危险格式化/复制 sink"
        }
      ]
    },
    {
      "name": "fromAdvSetMacMtuWan",
      "address": "0x744f4",
      "titles": [
        {
          "address": "0x744f4",
          "title": "fromAdvSetMacMtuWan 经 FUN_0007343c 将请求参数无长度检查 strcpy 到栈缓冲区"
        }
      ]
    },
    {
      "name": "FUN_00075ac8",
      "address": "0x75ac8",
      "titles": [
        {
          "address": "0x75ac8",
          "title": "FUN_00075ac8 请求参数 page 经 sprintf 写入 256 字节栈缓冲区，存在静态缓冲区溢出风险假设"
        }
      ]
    },
    {
      "name": "formDLNAserver",
      "address": "0xb1fdc",
      "titles": [
        {
          "address": "0xb1fdc",
          "title": "formDLNAserver 中 scanList 请求参数经 strtok/sprintf 循环写入 4096 字节栈缓冲区且无长度上限，存在缓冲区溢出静态风险"
        }
      ]
    },
    {
      "name": "formWanParameterSetting",
      "address": "0x70440",
      "titles": [
        {
          "address": "0x70440",
          "title": "formWanParameterSetting 的 multiWanEn 分支可能到达 doSystemCmd 命令执行汇点"
        }
      ]
    },
    {
      "name": "FUN_00088234",
      "address": "0x88234",
      "titles": [
        {
          "address": "0x88234",
          "title": "请求参数 dips 经 strncpy 写入 32 字节栈缓冲区且长度无上界（疑似缓冲区溢出）"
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
| formSetFirewallCfg | 0xac4d0 | Y |  | ✓ | completed | supported | 3/9 | 64406 | 17.6 |
| formSetPPTPUserList | 0xb77c4 | Y |  | ✓ | completed | supported | 2/6 | 21036 | 12.2 |
| aspTendaGetStatus | 0x46928 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x4f6c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouterStatus | 0x5d688 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x62c1c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 3/8 | 32401 | 13.2 |
| saveParentControlInfo | 0x856d4 | Y |  | ✓ | completed | supported | 3/10 | 36582 | 10.3 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetIpMacBind | 0x8ac68 | Y |  | ✓ | completed | supported | 4/9 | 50200 | 14.0 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/7 | 16713 | 6.7 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 3/9 | 32026 | 9.0 |
| formWifiBasicSet | 0x911b4 | Y |  | ✓ | completed | supported | 2/7 | 23946 | 8.0 |
| fromSetWirelessRepeat | 0xa1258 | Y |  | ✓ | completed | supported | 2/7 | 24473 | 7.8 |
| setSmartPowerManagement | 0xb3770 | Y |  | ✓ | completed | supported | 4/8 | 43286 | 13.0 |
| formGetPPTPServer | 0xb8578 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x2f240 | Y |  | ✓ | completed | supported | 4/11 | 52055 | 10.2 |
| FUN_0003e61c | 0x3e61c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysStatusHandle | 0x560d0 |  |  | FP | completed | supported | 2/7 | 13294 | 6.5 |
| formGetAllWanInfo | 0x56584 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPortStatus | 0x56a74 |  |  |  | completed | insufficient_evidence | 4/7 | 47216 | 13.3 |
| formGetSystemStatus | 0x57f84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x5ee18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDeviceDetail | 0x60324 |  |  |  | budget_exhausted | insufficient_evidence | 4/9 | 46799 | 12.0 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 3/8 | 29862 | 9.9 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 3/9 | 23589 | 10.7 |
| formSetQosBand | 0x6291c | Y |  |  | completed | insufficient_evidence | 4/9 | 51183 | 13.1 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_internet_set | 0x66814 |  |  | FP | completed | supported | 2/7 | 17492 | 7.3 |
| GetProduct | 0x67690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x76b6c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouteStatic | 0x78aa0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetAutoQosInfo | 0x80160 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| GetParentControlInfo | 0x835ec | Y |  | ✓ | completed | supported | 3/9 | 24332 | 8.1 |
| delParentControlOneInfo | 0x86a18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x87564 |  |  |  | completed | insufficient_evidence | 2/7 | 19104 | 7.5 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/7 | 14666 | 6.3 |
| fromGetSysTime | 0x8bdac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSchedWifi | 0x8d754 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| initWifiMacFilter | 0x94dcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMacFilterGet | 0x95e5c |  |  |  | completed | insufficient_evidence | 4/12 | 43914 | 12.3 |
| formStartWifiWps | 0x9c2bc |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x9f840 |  |  |  | completed | insufficient_evidence | 3/9 | 35530 | 8.5 |
| fromsetApModeCfg | 0xa0cac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUsbCfg | 0xa67a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetFirewallCfg | 0xad170 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIptv | 0xb032c | Y |  | ✓ | completed | supported | 2/7 | 17527 | 8.2 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetRebootTimer | 0xb2584 |  |  |  | completed | insufficient_evidence | 3/7 | 30381 | 10.4 |
| formSetPPTPServer | 0xb713c | Y |  | ✓ | completed | supported | 2/7 | 17233 | 7.4 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0xc3548 |  |  |  | completed | insufficient_evidence | 3/10 | 38207 | 7.4 |
| formDelMacfilterRule | 0xc4be8 |  |  |  | completed | insufficient_evidence | 2/7 | 23827 | 7.6 |
| FUN_0002a6f0 | 0x2a6f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0003bcb0 | 0x3bcb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mNatGetStatic | 0x43d18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspmGetIPRate | 0x44210 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formMfgTest | 0x44624 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 4/11 | 43489 | 9.0 |
| aspGetifnlist | 0x44e3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWriteFacMac | 0x45040 | Y |  | ✓ | completed | supported | 3/9 | 17960 | 7.4 |
| formTendaModelStatus | 0x4eed0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formQuickIndex | 0x4fd88 | Y |  | ✓ | completed | supported | 3/9 | 21135 | 8.0 |
| fromWizardHandle | 0x5025c | Y |  | ✓ | completed | supported | 3/10 | 37064 | 9.6 |
| fromAdvSetLanip | 0x53014 | Y |  |  | completed | insufficient_evidence | 4/10 | 64904 | 11.1 |
| formAdvGetLanIp | 0x5425c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysInfo | 0x55878 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanStatus | 0x55ea4 |  |  |  | completed | insufficient_evidence | 2/6 | 12914 | 6.8 |
| formGetWanStatistic | 0x562a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x5d4dc |  |  | FP | completed | supported | 2/6 | 12583 | 7.8 |
| formSetDeviceName | 0x6100c | Y |  | ✓ | completed | supported | 4/11 | 44685 | 10.0 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanParameter | 0x71958 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getAdvanceStatus | 0x727e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetMacMtuWan | 0x744f4 |  |  | FP | completed | supported | 3/9 | 34999 | 8.7 |
| formSetSafeWanWebMan | 0x74f60 | Y |  |  | completed | insufficient_evidence | 4/11 | 26855 | 8.8 |
| mDMZSetCfg | 0x755a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00075ac8 | 0x75ac8 |  |  | FP | completed | supported | 3/7 | 21908 | 8.8 |
| formSetVirtualSer | 0x76a4c | Y |  |  | budget_exhausted | insufficient_evidence | 4/9 | 38585 | 12.6 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 3/7 | 20669 | 10.9 |
| formNatSet | 0x771e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetRouteStatic | 0x78784 | Y |  |  | budget_exhausted | insufficient_evidence | 4/11 | 42407 | 10.1 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 2/7 | 13633 | 7.4 |
| fromSysToolChangePwd | 0x7a5dc |  |  |  | budget_exhausted | insufficient_evidence | 4/10 | 37788 | 9.4 |
| getParentControlAllInfo | 0x86530 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x87b30 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromDhcpSetSer | 0x87f2c |  |  |  | completed | insufficient_evidence | 2/7 | 15093 | 7.6 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolTime | 0x8b34c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getDnsCheck | 0x8c418 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| add_white_node | 0x8c7d8 |  |  |  | completed | contradicted | 3/7 | 23350 | 9.7 |
| formGetSchedLed | 0x8e4b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formBulletinSet | 0x8e940 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x92f60 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| addWifiMacFilter | 0x955ec | Y |  | ✓ | completed | supported | 2/7 | 20045 | 6.6 |
| delWifiMacFilter | 0x95a24 |  |  |  | completed | insufficient_evidence | 2/7 | 16702 | 6.6 |
| formWifiMacFilterSet | 0x963f4 |  |  |  | completed | insufficient_evidence | 4/12 | 40306 | 11.2 |
| formWifiRadioSet | 0x971fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x98070 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatisticClear | 0x98f3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiWpsStart | 0x9a42c | Y |  | ✓ | completed | supported | 2/7 | 13628 | 5.9 |
| formWifiWpsOOB | 0x9b798 | Y |  | ✓ | completed | supported | 3/10 | 24048 | 8.3 |
| formSetWifiWps | 0x9c0e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWrlStatus | 0xa4328 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSambaConf | 0xa5380 | Y |  | ✓ | completed | supported | 2/7 | 13843 | 6.4 |
| formsetUsbUnload | 0xa66e8 | Y |  | ✓ | completed | supported | 4/12 | 26199 | 9.1 |
| formExpandDlnaFile | 0xb1984 | Y |  | ✓ | completed | supported | 3/8 | 26304 | 9.8 |
| formDLNAserver | 0xb1fdc |  |  | FP | completed | supported | 2/7 | 19318 | 7.3 |
| formGetRebootTimer | 0xb29c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSmartPowerManagement | 0xb2eac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetPPTPClient | 0xb9988 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPPTPClient | 0xba118 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVpnStatus | 0xbb164 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0002a8fc | 0x2a8fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0002be4c | 0x2be4c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formExit | 0x2ee1c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetCharset | 0x43cb8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| asp_error_message | 0x44150 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| asp_error_redirect_url | 0x441b0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetCfm | 0x447e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| updateUrlLog | 0x451d8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_000453b8 | 0x453b8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolReboot | 0x4554c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetModeShow | 0x457f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetfilterMaxNum | 0x465e4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspTendaGetLongString | 0x4e3f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanNum | 0x56934 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetWanNum | 0x56998 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetMaxNatNum | 0x569fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysStatus | 0x61894 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetAdvanceStatus | 0x61fbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetHomeLink | 0x65074 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_get | 0x65540 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_usb_get | 0x6794c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaAte | 0x6c870 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| SetWebIpAccess | 0x6c8c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromWanPolicy | 0x6ca24 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWanParameterSetting | 0x70440 |  |  | FP | completed | supported | 4/12 | 30397 | 8.7 |
| FUN_00072678 | 0x72678 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvGetMacMtuWan | 0x74b78 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSafeWanWebMan | 0x7519c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mDMZGetCfg | 0x7579c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspNatSet | 0x77124 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspmGetRouteTable | 0x7804c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolSysLog | 0x79f50 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysLog | 0x79fac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromLogsSetting | 0x7a308 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolRestoreSet | 0x7a484 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| SysToolpassword | 0x7a4d8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolBaseUser | 0x7a97c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSystemSet | 0x7ab74 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolGetUpgrade | 0x7ac8c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolSetUpgrade | 0x7ad80 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetAutoQosInfo | 0x7fe94 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetBandWidthSpeed | 0x8031c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUpnpLists | 0x87c5c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00088234 | 0x88234 |  |  | FP | completed | supported | 2/7 | 16463 | 9.9 |
| formGetDhcpServer | 0x8850c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formTendaGetDhcpClients | 0x894d4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formTendaGetGuestDhcpClients | 0x898d0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| setDnsCheck | 0x8c1e4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSchedLed | 0x8dfa8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetPortVlan | 0x8eb6c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspGetPortShow | 0x8ebf8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBasicGet | 0x8fa28 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiClientList | 0x948c8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiClientListAll | 0x94b68 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiRadioGet | 0x96a98 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerGet | 0x986e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatistic | 0x98858 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestGet | 0x98fb4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatus | 0x99a40 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiConfigGet | 0x9a2f4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWifiWps | 0x9c3ac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromgetApModeCfg | 0xa10e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingGet | 0xa4ddc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUsbPrint | 0xa51f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSambaConf | 0xa577c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUSBStatus | 0xa63f8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formNotNowUpgrade | 0xae1ac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAliScheduleStatus | 0xafaa0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetIptv | 0xb07dc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetMacFilterCfg | 0xbd52c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetMacFilterCfg | 0xc0778 |  |  |  | budget_exhausted | insufficient_evidence | 4/12 | 65839 | 9.6 |
| formGetMacfilterRuleList | 0xc61ac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

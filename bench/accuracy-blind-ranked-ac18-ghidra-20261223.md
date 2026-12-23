# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 22:10:07
- label: `blind-ranked-ac18-ghidra`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 125,
  "truth_in_selected": 30,
  "negatives_in_selected": 4,
  "processed": 125,
  "prefiltered_candidates": 72,
  "api_processed": 53,
  "completed": 52,
  "model_error": 0,
  "truth_supported": 26,
  "truth_in_processed": 30,
  "recall_over_processed_truth": 0.8667,
  "truth_n": 33,
  "cve_n": 52,
  "recall_over_selected_truth": 0.8667,
  "recall_over_all_truth": 0.7879,
  "recall_over_all_truth35": null,
  "cves_supported": 41,
  "cve_recall_over_all": 0.7885,
  "cve_recall_over_43": null,
  "supported_candidates_total": 42,
  "non_truth_supported": 16,
  "precision_relative_nvd": 0.619,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 1.18,
  "mean_tool_calls": 3.54,
  "total_model_requests": 149,
  "total_tokens": 1365461,
  "total_seconds_wall": 448.3,
  "truth_supported_names": [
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
    "formSetQosBand",
    "formSetSambaConf",
    "formSetSpeedWan",
    "formWifiWpsOOB",
    "formWifiWpsStart",
    "form_fast_setting_wifi_set",
    "formsetUsbUnload",
    "fromAddressNat",
    "fromAdvSetLanip",
    "fromDhcpListClient",
    "fromNatStaticSetting",
    "fromSetRouteStatic",
    "fromSetSysTime",
    "fromSetWirelessRepeat",
    "setSchedWifi",
    "setSmartPowerManagement"
  ],
  "truth_missed_names": [
    "R7WebsSecurityHandler",
    "formSetRebootTimer",
    "formSetSafeWanWebMan",
    "fromAdvSetMacMtuWan"
  ],
  "non_truth_supported_cases": [
    {
      "name": "saveParentControlInfo",
      "address": "0x856d4",
      "titles": [
        {
          "address": "0x856d4",
          "title": "saveParentControlInfo 请求可控参数未经长度约束进入 strcpy/sprintf 栈缓冲（潜在缓冲区溢出）"
        }
      ]
    },
    {
      "name": "fromSetIpMacBind",
      "address": "0x8ac68",
      "titles": [
        {
          "address": "0x8ac68",
          "title": "fromSetIpMacBind 中请求参数未经长度校验经 strcpy 写入栈缓冲区（栈溢出静态风险）"
        }
      ]
    },
    {
      "name": "formWifiBasicSet",
      "address": "0x911b4",
      "titles": [
        {
          "address": "0x911b4",
          "title": "formWifiBasicSet 中请求参数 security/security_5g 经 strcpy 写入 256 字节栈缓冲区，存在栈缓冲区溢出风险"
        }
      ]
    },
    {
      "name": "fromSysStatusHandle",
      "address": "0x560d0",
      "titles": [
        {
          "address": "0x560d0",
          "title": "fromSysStatusHandle 中 wanid 请求参数流入 doSystemCmd 命令构造，存在命令注入风险假设"
        }
      ]
    },
    {
      "name": "form_fast_setting_internet_set",
      "address": "0x66814",
      "titles": [
        {
          "address": "0x66814",
          "title": "form_fast_setting_internet_set 请求参数 mac 流向 printf/SetValue 的潜在格式化输出与缓冲区风险"
        }
      ]
    },
    {
      "name": "GetParentControlInfo",
      "address": "0x835ec",
      "titles": [
        {
          "address": "0x835ec",
          "title": "GetParentControlInfo 中 mac 请求参数未校验长度即 strcpy 到 0x254 堆缓冲区，存在堆缓冲区溢出风险"
        }
      ]
    },
    {
      "name": "formSetParentControlEnable",
      "address": "0x87564",
      "titles": [
        {
          "address": "0x87564",
          "title": "formSetParentControlEnable 存在请求输入到无长度界格式化写入的风险（静态假设）"
        }
      ]
    },
    {
      "name": "formWifiMacFilterGet",
      "address": "0x95e5c",
      "titles": [
        {
          "address": "0x95e5c",
          "title": "formWifiMacFilterGet 请求参数 index 经链式传播至 8 字节栈缓冲区的 sprintf（潜在栈缓冲区溢出）"
        }
      ]
    },
    {
      "name": "formAddMacfilterRule",
      "address": "0xc3548",
      "titles": [
        {
          "address": "0xc3548",
          "title": "formAddMacfilterRule 将请求来源 mac 值直接作为 printf 格式串参数，存在格式串/缓冲区风险静态假设"
        }
      ]
    },
    {
      "name": "formWriteFacMac",
      "address": "0x45040",
      "titles": [
        {
          "address": "0x45040",
          "title": "formWriteFacMac 请求参数 mac 未校验即拼入 doSystemCmd 命令，存在命令注入风险"
        }
      ]
    },
    {
      "name": "formGetWanStatus",
      "address": "0x55ea4",
      "titles": [
        {
          "address": "0x55ea4",
          "title": "formGetWanStatus 请求参数经整数格式化写入固定栈缓冲区的溢出假设（实际溢出可能性低）"
        }
      ]
    },
    {
      "name": "FUN_00075ac8",
      "address": "0x75ac8",
      "titles": [
        {
          "address": "0x75ac8",
          "title": "FUN_00075ac8 的 page 请求参数经 sprintf 写入未做长度检查的栈缓冲区"
        }
      ]
    },
    {
      "name": "formSetVirtualSer",
      "address": "0x76a4c",
      "titles": [
        {
          "address": "0x76a4c",
          "title": "formSetVirtualSer 的请求参数经无界 sscanf/sprintf 到达固定栈缓冲区"
        }
      ]
    },
    {
      "name": "fromSysToolChangePwd",
      "address": "0x7a5dc",
      "titles": [
        {
          "address": "0x7a5dc",
          "title": "fromSysToolChangePwd 请求参数经 printf 格式串的潜在风险"
        }
      ]
    },
    {
      "name": "fromDhcpSetSer",
      "address": "0x87f2c",
      "titles": [
        {
          "address": "0x87f2c",
          "title": "fromDhcpSetSer 中 lease 请求参数经 atoi 后进入 sprintf 写栈缓冲区，存在缓冲区溢出静态风险假设"
        }
      ]
    },
    {
      "name": "formDLNAserver",
      "address": "0xb1fdc",
      "titles": [
        {
          "address": "0xb1fdc",
          "title": "formDLNAserver 对请求参数 scanList 的重复 sprintf 累加写入，可能导致栈缓冲区溢出"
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
| formSetFirewallCfg | 0xac4d0 | Y |  | ✓ | completed | supported | 2/7 | 20884 | 5.4 |
| formSetPPTPUserList | 0xb77c4 | Y |  | ✓ | completed | supported | 2/7 | 19659 | 9.3 |
| aspTendaGetStatus | 0x46928 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x4f6c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouterStatus | 0x5d688 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x62c1c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 2/7 | 20015 | 8.5 |
| saveParentControlInfo | 0x856d4 |  |  | FP | completed | supported | 3/9 | 37081 | 13.3 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetIpMacBind | 0x8ac68 |  |  | FP | completed | supported | 4/8 | 45858 | 7.8 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/6 | 15424 | 9.2 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 2/7 | 17979 | 8.6 |
| formWifiBasicSet | 0x911b4 |  |  | FP | completed | supported | 4/8 | 52108 | 14.1 |
| fromSetWirelessRepeat | 0xa1258 | Y |  | ✓ | completed | supported | 2/7 | 21884 | 7.5 |
| setSmartPowerManagement | 0xb3770 | Y |  | ✓ | completed | supported | 2/7 | 16439 | 5.1 |
| formGetPPTPServer | 0xb8578 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x2f240 | Y |  |  | budget_exhausted | insufficient_evidence | 4/9 | 42894 | 9.7 |
| FUN_0003e61c | 0x3e61c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysStatusHandle | 0x560d0 |  |  | FP | completed | supported | 2/7 | 13032 | 8.2 |
| formGetAllWanInfo | 0x56584 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPortStatus | 0x56a74 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSystemStatus | 0x57f84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x5ee18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDeviceDetail | 0x60324 |  |  |  | completed | insufficient_evidence | 3/10 | 33275 | 8.9 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 3/8 | 29368 | 11.2 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 2/7 | 14113 | 7.1 |
| formSetQosBand | 0x6291c | Y |  | ✓ | completed | supported | 4/10 | 47927 | 14.0 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_internet_set | 0x66814 |  |  | FP | completed | supported | 4/12 | 37788 | 8.4 |
| GetProduct | 0x67690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x76b6c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouteStatic | 0x78aa0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetAutoQosInfo | 0x80160 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| GetParentControlInfo | 0x835ec |  |  | FP | completed | supported | 3/9 | 21146 | 7.4 |
| delParentControlOneInfo | 0x86a18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x87564 |  |  | FP | completed | supported | 3/9 | 43249 | 9.5 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/7 | 13901 | 5.5 |
| fromGetSysTime | 0x8bdac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSchedWifi | 0x8d754 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| initWifiMacFilter | 0x94dcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMacFilterGet | 0x95e5c |  |  | FP | completed | supported | 4/10 | 32190 | 7.9 |
| formStartWifiWps | 0x9c2bc |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x9f840 |  |  |  | completed | insufficient_evidence | 3/9 | 31789 | 11.0 |
| fromsetApModeCfg | 0xa0cac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUsbCfg | 0xa67a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetFirewallCfg | 0xad170 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIptv | 0xb032c | Y |  | ✓ | completed | supported | 3/8 | 27227 | 11.4 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetRebootTimer | 0xb2584 | Y |  |  | completed | insufficient_evidence | 2/6 | 15986 | 7.1 |
| formSetPPTPServer | 0xb713c | Y |  | ✓ | completed | supported | 2/7 | 16562 | 5.9 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0xc3548 |  |  | FP | completed | supported | 4/12 | 52604 | 8.1 |
| formDelMacfilterRule | 0xc4be8 |  |  |  | completed | insufficient_evidence | 3/11 | 37380 | 6.6 |
| FUN_0002a6f0 | 0x2a6f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0003bcb0 | 0x3bcb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mNatGetStatic | 0x43d18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspmGetIPRate | 0x44210 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formMfgTest | 0x44624 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 4/12 | 44100 | 9.4 |
| aspGetifnlist | 0x44e3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWriteFacMac | 0x45040 |  |  | FP | completed | supported | 2/7 | 11500 | 5.1 |
| formTendaModelStatus | 0x4eed0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formQuickIndex | 0x4fd88 | Y |  | ✓ | completed | supported | 3/9 | 21116 | 7.2 |
| fromWizardHandle | 0x5025c |  |  |  | completed | insufficient_evidence | 2/7 | 23400 | 7.3 |
| fromAdvSetLanip | 0x53014 | Y |  | ✓ | completed | supported | 4/11 | 52210 | 8.1 |
| formAdvGetLanIp | 0x5425c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysInfo | 0x55878 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanStatus | 0x55ea4 |  |  | FP | completed | supported | 2/7 | 12757 | 5.5 |
| formGetWanStatistic | 0x562a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x5d4dc |  |  |  | completed | insufficient_evidence | 3/9 | 19293 | 11.1 |
| formSetDeviceName | 0x6100c | Y |  | ✓ | completed | supported | 2/7 | 19137 | 6.7 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanParameter | 0x71958 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getAdvanceStatus | 0x727e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetMacMtuWan | 0x744f4 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSafeWanWebMan | 0x74f60 | Y |  |  | completed | insufficient_evidence | 4/9 | 33567 | 9.6 |
| mDMZSetCfg | 0x755a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00075ac8 | 0x75ac8 |  |  | FP | completed | supported | 3/7 | 20573 | 9.7 |
| formSetVirtualSer | 0x76a4c |  |  | FP | completed | supported | 3/8 | 23239 | 5.6 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 2/7 | 12477 | 9.2 |
| formNatSet | 0x771e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 3/10 | 29260 | 7.3 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 2/7 | 12878 | 8.4 |
| fromSysToolChangePwd | 0x7a5dc |  |  | FP | completed | supported | 2/7 | 14940 | 7.9 |
| getParentControlAllInfo | 0x86530 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x87b30 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromDhcpSetSer | 0x87f2c |  |  | FP | completed | supported | 2/7 | 14139 | 6.6 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolTime | 0x8b34c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getDnsCheck | 0x8c418 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| add_white_node | 0x8c7d8 |  |  |  | completed | contradicted | 2/7 | 14252 | 9.6 |
| formGetSchedLed | 0x8e4b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formBulletinSet | 0x8e940 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x92f60 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| addWifiMacFilter | 0x955ec | Y |  | ✓ | completed | supported | 4/12 | 39890 | 12.2 |
| delWifiMacFilter | 0x95a24 |  |  |  | completed | contradicted | 3/7 | 24212 | 10.9 |
| formWifiMacFilterSet | 0x963f4 |  |  |  | completed | insufficient_evidence | 3/11 | 28287 | 8.2 |
| formWifiRadioSet | 0x971fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x98070 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatisticClear | 0x98f3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiWpsStart | 0x9a42c | Y |  | ✓ | completed | supported | 2/7 | 13347 | 8.6 |
| formWifiWpsOOB | 0x9b798 | Y |  | ✓ | completed | supported | 2/7 | 13913 | 4.2 |
| formSetWifiWps | 0x9c0e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWrlStatus | 0xa4328 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSambaConf | 0xa5380 | Y |  | ✓ | completed | supported | 4/11 | 29184 | 7.8 |
| formsetUsbUnload | 0xa66e8 | Y |  | ✓ | completed | supported | 3/10 | 19055 | 6.6 |
| formExpandDlnaFile | 0xb1984 | Y |  | ✓ | completed | supported | 3/9 | 24543 | 10.6 |
| formDLNAserver | 0xb1fdc |  |  | FP | completed | supported | 2/7 | 16430 | 8.2 |
| formGetRebootTimer | 0xb29c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSmartPowerManagement | 0xb2eac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetPPTPClient | 0xb9988 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPPTPClient | 0xba118 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVpnStatus | 0xbb164 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

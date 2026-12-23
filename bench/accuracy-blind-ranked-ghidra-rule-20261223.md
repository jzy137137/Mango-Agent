# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 17:54:04
- label: `blind-ranked-ghidra-rule`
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
  "completed": 125,
  "model_error": 0,
  "truth_supported": 34,
  "truth_in_processed": 35,
  "recall_over_processed_truth": 0.9714,
  "recall_over_selected_truth": 0.9714,
  "recall_over_all_truth35": 0.9714,
  "cves_supported": 42,
  "cve_recall_over_43": 0.9767,
  "supported_candidates_total": 52,
  "non_truth_supported": 18,
  "precision_relative_nvd": 0.6538,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 2.0,
  "mean_tool_calls": 6.0,
  "total_model_requests": 250,
  "total_tokens": 1447276,
  "total_seconds_wall": 79.5,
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
    "formSetSafeWanWebMan",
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
    "fromSetRouteStatic",
    "fromSetSysTime",
    "fromSetWirelessRepeat",
    "fromWizardHandle",
    "saveParentControlInfo",
    "setSchedWifi",
    "setSmartPowerManagement"
  ],
  "truth_missed_names": [
    "formQuickIndex"
  ],
  "non_truth_supported_cases": [
    {
      "name": "fromSysStatusHandle",
      "address": "0x560d0",
      "titles": [
        {
          "address": "0x560d0",
          "title": "rule-mock: chain exists for reachable handler fromSysStatusHandle"
        }
      ]
    },
    {
      "name": "formGetDeviceDetail",
      "address": "0x60324",
      "titles": [
        {
          "address": "0x60324",
          "title": "rule-mock: chain exists for reachable handler formGetDeviceDetail"
        }
      ]
    },
    {
      "name": "form_fast_setting_internet_set",
      "address": "0x66814",
      "titles": [
        {
          "address": "0x66814",
          "title": "rule-mock: chain exists for reachable handler form_fast_setting_internet_set"
        }
      ]
    },
    {
      "name": "formSetParentControlEnable",
      "address": "0x87564",
      "titles": [
        {
          "address": "0x87564",
          "title": "rule-mock: chain exists for reachable handler formSetParentControlEnable"
        }
      ]
    },
    {
      "name": "formWifiMacFilterGet",
      "address": "0x95e5c",
      "titles": [
        {
          "address": "0x95e5c",
          "title": "rule-mock: chain exists for reachable handler formWifiMacFilterGet"
        }
      ]
    },
    {
      "name": "fromSetWifiGusetBasic",
      "address": "0x9f840",
      "titles": [
        {
          "address": "0x9f840",
          "title": "rule-mock: chain exists for reachable handler fromSetWifiGusetBasic"
        }
      ]
    },
    {
      "name": "formSetRebootTimer",
      "address": "0xb2584",
      "titles": [
        {
          "address": "0xb2584",
          "title": "rule-mock: chain exists for reachable handler formSetRebootTimer"
        }
      ]
    },
    {
      "name": "formAddMacfilterRule",
      "address": "0xc3548",
      "titles": [
        {
          "address": "0xc3548",
          "title": "rule-mock: chain exists for reachable handler formAddMacfilterRule"
        }
      ]
    },
    {
      "name": "formDelMacfilterRule",
      "address": "0xc4be8",
      "titles": [
        {
          "address": "0xc4be8",
          "title": "rule-mock: chain exists for reachable handler formDelMacfilterRule"
        }
      ]
    },
    {
      "name": "formGetWanStatus",
      "address": "0x55ea4",
      "titles": [
        {
          "address": "0x55ea4",
          "title": "rule-mock: chain exists for reachable handler formGetWanStatus"
        }
      ]
    },
    {
      "name": "formsetNotUpgrade",
      "address": "0x5d4dc",
      "titles": [
        {
          "address": "0x5d4dc",
          "title": "rule-mock: chain exists for reachable handler formsetNotUpgrade"
        }
      ]
    },
    {
      "name": "FUN_00075ac8",
      "address": "0x75ac8",
      "titles": [
        {
          "address": "0x75ac8",
          "title": "rule-mock: chain exists for reachable handler FUN_00075ac8"
        }
      ]
    },
    {
      "name": "fromSysToolChangePwd",
      "address": "0x7a5dc",
      "titles": [
        {
          "address": "0x7a5dc",
          "title": "rule-mock: chain exists for reachable handler fromSysToolChangePwd"
        }
      ]
    },
    {
      "name": "fromDhcpSetSer",
      "address": "0x87f2c",
      "titles": [
        {
          "address": "0x87f2c",
          "title": "rule-mock: chain exists for reachable handler fromDhcpSetSer"
        }
      ]
    },
    {
      "name": "add_white_node",
      "address": "0x8c7d8",
      "titles": [
        {
          "address": "0x8c7d8",
          "title": "rule-mock: chain exists for reachable handler add_white_node"
        }
      ]
    },
    {
      "name": "delWifiMacFilter",
      "address": "0x95a24",
      "titles": [
        {
          "address": "0x95a24",
          "title": "rule-mock: chain exists for reachable handler delWifiMacFilter"
        }
      ]
    },
    {
      "name": "formWifiMacFilterSet",
      "address": "0x963f4",
      "titles": [
        {
          "address": "0x963f4",
          "title": "rule-mock: chain exists for reachable handler formWifiMacFilterSet"
        }
      ]
    },
    {
      "name": "formDLNAserver",
      "address": "0xb1fdc",
      "titles": [
        {
          "address": "0xb1fdc",
          "title": "rule-mock: chain exists for reachable handler formDLNAserver"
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
| formSetFirewallCfg | 0xac4d0 | Y |  | ✓ | completed | supported | 2/6 | 14714 | 0.6 |
| formSetPPTPUserList | 0xb77c4 | Y |  | ✓ | completed | supported | 2/6 | 13458 | 0.6 |
| aspTendaGetStatus | 0x46928 |  |  |  | completed | insufficient_evidence | 2/6 | 16000 | 0.7 |
| TendaTelnet | 0x4f6c4 |  |  |  | completed | insufficient_evidence | 2/6 | 9249 | 0.6 |
| formGetRouterStatus | 0x5d688 |  |  |  | completed | insufficient_evidence | 2/6 | 16033 | 0.7 |
| formGetQosBand | 0x62c1c |  |  |  | completed | insufficient_evidence | 2/6 | 13624 | 0.7 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 2/6 | 14029 | 0.6 |
| saveParentControlInfo | 0x856d4 | Y |  | ✓ | completed | supported | 2/6 | 14744 | 0.6 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | completed | insufficient_evidence | 2/6 | 15818 | 0.6 |
| fromSetIpMacBind | 0x8ac68 | Y |  | ✓ | completed | supported | 2/6 | 14022 | 0.6 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/6 | 11485 | 0.6 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 2/6 | 12749 | 0.6 |
| formWifiBasicSet | 0x911b4 | Y |  | ✓ | completed | supported | 2/6 | 16071 | 0.6 |
| fromSetWirelessRepeat | 0xa1258 | Y |  | ✓ | completed | supported | 2/6 | 14640 | 0.6 |
| setSmartPowerManagement | 0xb3770 | Y |  | ✓ | completed | supported | 2/6 | 11997 | 0.6 |
| formGetPPTPServer | 0xb8578 |  |  |  | completed | insufficient_evidence | 2/6 | 13643 | 0.7 |
| R7WebsSecurityHandler | 0x2f240 | Y |  | ✓ | completed | supported | 2/6 | 14158 | 0.6 |
| FUN_0003e61c | 0x3e61c |  |  |  | completed | insufficient_evidence | 2/6 | 11236 | 0.6 |
| fromSysStatusHandle | 0x560d0 |  |  | FP | completed | supported | 2/6 | 9998 | 0.6 |
| formGetAllWanInfo | 0x56584 |  |  |  | completed | insufficient_evidence | 2/6 | 9880 | 0.6 |
| formGetPortStatus | 0x56a74 |  |  |  | completed | insufficient_evidence | 2/6 | 14692 | 0.7 |
| formGetSystemStatus | 0x57f84 |  |  |  | completed | insufficient_evidence | 2/6 | 13657 | 0.7 |
| formGetOnlineList | 0x5ee18 |  |  |  | completed | insufficient_evidence | 2/6 | 13667 | 0.7 |
| formGetDeviceDetail | 0x60324 |  |  | FP | completed | supported | 2/6 | 14090 | 0.7 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 2/6 | 12966 | 0.6 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 2/6 | 10608 | 0.6 |
| formSetQosBand | 0x6291c | Y |  | ✓ | completed | supported | 2/6 | 12739 | 0.6 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | completed | insufficient_evidence | 2/6 | 14060 | 0.7 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | completed | insufficient_evidence | 2/6 | 9550 | 0.6 |
| form_fast_setting_internet_set | 0x66814 |  |  | FP | completed | supported | 2/6 | 11381 | 0.6 |
| GetProduct | 0x67690 |  |  |  | completed | insufficient_evidence | 2/6 | 10068 | 0.6 |
| formGetVirtualSer | 0x76b6c |  |  |  | completed | insufficient_evidence | 2/6 | 10301 | 0.6 |
| formGetRouteStatic | 0x78aa0 |  |  |  | completed | insufficient_evidence | 2/6 | 13670 | 0.6 |
| formSetAutoQosInfo | 0x80160 |  |  |  | completed | insufficient_evidence | 2/6 | 9664 | 0.6 |
| GetParentControlInfo | 0x835ec | Y |  | ✓ | completed | supported | 2/6 | 10363 | 0.7 |
| delParentControlOneInfo | 0x86a18 |  |  |  | completed | insufficient_evidence | 2/6 | 10483 | 0.6 |
| formSetParentControlEnable | 0x87564 |  |  | FP | completed | supported | 2/6 | 12784 | 0.6 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/6 | 10508 | 0.6 |
| fromGetSysTime | 0x8bdac |  |  |  | completed | insufficient_evidence | 2/6 | 10339 | 0.6 |
| getSchedWifi | 0x8d754 |  |  |  | completed | insufficient_evidence | 2/6 | 11183 | 0.6 |
| initWifiMacFilter | 0x94dcc |  |  |  | completed | insufficient_evidence | 2/6 | 10880 | 0.7 |
| formWifiMacFilterGet | 0x95e5c |  |  | FP | completed | supported | 2/6 | 11515 | 0.6 |
| formStartWifiWps | 0x9c2bc |  | Y |  | completed | insufficient_evidence | 2/6 | 9122 | 0.6 |
| fromSetWifiGusetBasic | 0x9f840 |  |  | FP | completed | supported | 2/6 | 13674 | 0.6 |
| fromsetApModeCfg | 0xa0cac |  |  |  | completed | insufficient_evidence | 2/6 | 10036 | 0.6 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | completed | insufficient_evidence | 2/6 | 13929 | 0.6 |
| formGetUsbCfg | 0xa67a4 |  |  |  | completed | insufficient_evidence | 2/6 | 11020 | 0.7 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | completed | insufficient_evidence | 2/6 | 11624 | 0.7 |
| formGetFirewallCfg | 0xad170 |  |  |  | completed | insufficient_evidence | 2/6 | 10255 | 0.6 |
| formSetIptv | 0xb032c | Y |  | ✓ | completed | supported | 2/6 | 11882 | 0.6 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | completed | insufficient_evidence | 2/6 | 11738 | 0.7 |
| formSetRebootTimer | 0xb2584 |  |  | FP | completed | supported | 2/6 | 12166 | 0.6 |
| formSetPPTPServer | 0xb713c | Y |  | ✓ | completed | supported | 2/6 | 11717 | 0.6 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | completed | insufficient_evidence | 2/6 | 11033 | 0.6 |
| formAddMacfilterRule | 0xc3548 |  |  | FP | completed | supported | 2/6 | 16172 | 0.6 |
| formDelMacfilterRule | 0xc4be8 |  |  | FP | completed | supported | 2/6 | 14628 | 0.6 |
| FUN_0002a6f0 | 0x2a6f0 |  |  |  | completed | insufficient_evidence | 2/6 | 9413 | 0.6 |
| FUN_0003bcb0 | 0x3bcb0 |  |  |  | completed | insufficient_evidence | 2/6 | 10015 | 0.7 |
| mNatGetStatic | 0x43d18 |  |  |  | completed | insufficient_evidence | 2/6 | 10120 | 0.6 |
| aspmGetIPRate | 0x44210 |  |  |  | completed | insufficient_evidence | 2/6 | 9812 | 0.6 |
| formMfgTest | 0x44624 |  | Y |  | completed | insufficient_evidence | 2/6 | 9429 | 0.6 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 2/6 | 13147 | 0.6 |
| aspGetifnlist | 0x44e3c |  |  |  | completed | insufficient_evidence | 2/6 | 9748 | 0.6 |
| formWriteFacMac | 0x45040 | Y |  | ✓ | completed | supported | 2/6 | 9294 | 0.6 |
| formTendaModelStatus | 0x4eed0 |  |  |  | completed | insufficient_evidence | 2/6 | 11038 | 0.6 |
| formQuickIndex | 0x4fd88 | Y |  |  | completed | insufficient_evidence | 2/6 | 9891 | 0.6 |
| fromWizardHandle | 0x5025c | Y |  | ✓ | completed | supported | 2/6 | 16084 | 0.7 |
| fromAdvSetLanip | 0x53014 | Y |  | ✓ | completed | supported | 2/6 | 16149 | 0.7 |
| formAdvGetLanIp | 0x5425c |  |  |  | completed | insufficient_evidence | 2/6 | 13654 | 0.7 |
| formGetSysInfo | 0x55878 |  |  |  | completed | insufficient_evidence | 2/6 | 11052 | 0.7 |
| formGetWanStatus | 0x55ea4 |  |  | FP | completed | supported | 2/6 | 9886 | 0.6 |
| formGetWanStatistic | 0x562a4 |  |  |  | completed | insufficient_evidence | 2/6 | 10006 | 0.7 |
| formsetNotUpgrade | 0x5d4dc |  |  | FP | completed | supported | 2/6 | 9754 | 0.6 |
| formSetDeviceName | 0x6100c | Y |  | ✓ | completed | supported | 2/6 | 12328 | 0.6 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | completed | insufficient_evidence | 2/6 | 9674 | 0.7 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | completed | insufficient_evidence | 2/6 | 10947 | 0.6 |
| formGetWanParameter | 0x71958 |  | Y |  | completed | insufficient_evidence | 2/6 | 12895 | 0.7 |
| getAdvanceStatus | 0x727e0 |  |  |  | completed | insufficient_evidence | 2/6 | 12375 | 0.7 |
| fromAdvSetMacMtuWan | 0x744f4 |  |  |  | completed | insufficient_evidence | 2/6 | 9886 | 0.6 |
| formSetSafeWanWebMan | 0x74f60 | Y |  | ✓ | completed | supported | 2/6 | 9943 | 0.6 |
| mDMZSetCfg | 0x755a4 |  |  |  | completed | insufficient_evidence | 2/6 | 9451 | 0.6 |
| FUN_00075ac8 | 0x75ac8 |  |  | FP | completed | supported | 2/6 | 10118 | 0.6 |
| formSetVirtualSer | 0x76a4c | Y |  | ✓ | completed | supported | 2/6 | 10371 | 0.6 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 2/6 | 9628 | 0.6 |
| formNatSet | 0x771e8 |  |  |  | completed | insufficient_evidence | 2/6 | 9053 | 0.6 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | completed | insufficient_evidence | 2/6 | 10417 | 0.6 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | completed | insufficient_evidence | 2/6 | 10413 | 0.6 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 2/6 | 11780 | 0.6 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 2/6 | 10030 | 0.6 |
| fromSysToolChangePwd | 0x7a5dc |  |  | FP | completed | supported | 2/6 | 10916 | 0.6 |
| getParentControlAllInfo | 0x86530 |  |  |  | completed | insufficient_evidence | 2/6 | 10700 | 0.7 |
| formSetUpnp | 0x87b30 |  |  |  | completed | insufficient_evidence | 2/6 | 9169 | 0.6 |
| fromDhcpSetSer | 0x87f2c |  |  | FP | completed | supported | 2/6 | 10429 | 0.6 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | completed | insufficient_evidence | 2/6 | 10956 | 0.8 |
| fromSysToolTime | 0x8b34c |  |  |  | completed | insufficient_evidence | 2/6 | 10523 | 0.8 |
| getDnsCheck | 0x8c418 |  |  |  | completed | insufficient_evidence | 2/6 | 10890 | 0.8 |
| add_white_node | 0x8c7d8 |  |  | FP | completed | supported | 2/6 | 10596 | 0.6 |
| formGetSchedLed | 0x8e4b4 |  |  |  | completed | insufficient_evidence | 2/6 | 9953 | 0.6 |
| formBulletinSet | 0x8e940 |  |  |  | completed | insufficient_evidence | 2/6 | 9459 | 0.6 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | completed | insufficient_evidence | 2/6 | 11023 | 0.7 |
| formWifiApScan | 0x92f60 |  |  |  | completed | insufficient_evidence | 2/6 | 13802 | 0.7 |
| addWifiMacFilter | 0x955ec | Y |  | ✓ | completed | supported | 2/6 | 12121 | 0.6 |
| delWifiMacFilter | 0x95a24 |  |  | FP | completed | supported | 2/6 | 11195 | 0.7 |
| formWifiMacFilterSet | 0x963f4 |  |  | FP | completed | supported | 2/6 | 12196 | 0.6 |
| formWifiRadioSet | 0x971fc |  |  |  | completed | insufficient_evidence | 2/6 | 13705 | 0.6 |
| formWifiPowerSet | 0x98070 |  |  |  | completed | insufficient_evidence | 2/6 | 11001 | 0.7 |
| formWifiStatisticClear | 0x98f3c |  |  |  | completed | insufficient_evidence | 2/6 | 8973 | 0.6 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | completed | insufficient_evidence | 2/6 | 10816 | 0.6 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | completed | insufficient_evidence | 2/6 | 10057 | 0.6 |
| formWifiWpsStart | 0x9a42c | Y |  | ✓ | completed | supported | 2/6 | 10221 | 0.6 |
| formWifiWpsOOB | 0x9b798 | Y |  | ✓ | completed | supported | 2/6 | 10698 | 0.6 |
| formSetWifiWps | 0x9c0e8 |  |  |  | completed | insufficient_evidence | 2/6 | 9338 | 0.6 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | completed | insufficient_evidence | 2/6 | 13209 | 0.7 |
| fromGetWrlStatus | 0xa4328 |  |  |  | completed | insufficient_evidence | 2/6 | 14099 | 0.7 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | completed | insufficient_evidence | 2/6 | 9199 | 0.6 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | completed | insufficient_evidence | 2/6 | 9187 | 0.6 |
| formSetSambaConf | 0xa5380 | Y |  | ✓ | completed | supported | 2/6 | 10343 | 0.6 |
| formsetUsbUnload | 0xa66e8 | Y |  | ✓ | completed | supported | 2/6 | 9339 | 0.6 |
| formExpandDlnaFile | 0xb1984 | Y |  | ✓ | completed | supported | 2/6 | 11515 | 1.0 |
| formDLNAserver | 0xb1fdc |  |  | FP | completed | supported | 2/6 | 11515 | 1.0 |
| formGetRebootTimer | 0xb29c4 |  |  |  | completed | insufficient_evidence | 2/6 | 10407 | 0.7 |
| getSmartPowerManagement | 0xb2eac |  |  |  | completed | insufficient_evidence | 2/6 | 11074 | 0.6 |
| formSetPPTPClient | 0xb9988 |  |  |  | completed | insufficient_evidence | 2/6 | 11317 | 0.6 |
| formGetPPTPClient | 0xba118 |  |  |  | completed | insufficient_evidence | 2/6 | 13109 | 0.6 |
| formGetVpnStatus | 0xbb164 |  |  |  | completed | insufficient_evidence | 2/6 | 10713 | 0.6 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth35 is a lower-bound projection.

# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 22:09:48
- label: `blind-ranked-ac18-ghidra-rule`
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
  "completed": 53,
  "model_error": 0,
  "truth_supported": 29,
  "truth_in_processed": 30,
  "recall_over_processed_truth": 0.9667,
  "truth_n": 33,
  "cve_n": 52,
  "recall_over_selected_truth": 0.9667,
  "recall_over_all_truth": 0.8788,
  "recall_over_all_truth35": null,
  "cves_supported": 45,
  "cve_recall_over_all": 0.8654,
  "cve_recall_over_43": null,
  "supported_candidates_total": 53,
  "non_truth_supported": 24,
  "precision_relative_nvd": 0.5472,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 0.85,
  "mean_tool_calls": 2.54,
  "total_model_requests": 106,
  "total_tokens": 649688,
  "total_seconds_wall": 37.4,
  "truth_supported_names": [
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
    "formSetQosBand",
    "formSetRebootTimer",
    "formSetSafeWanWebMan",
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
    "fromAdvSetMacMtuWan"
  ],
  "non_truth_supported_cases": [
    {
      "name": "saveParentControlInfo",
      "address": "0x856d4",
      "titles": [
        {
          "address": "0x856d4",
          "title": "rule-mock: chain exists for reachable handler saveParentControlInfo"
        }
      ]
    },
    {
      "name": "fromSetIpMacBind",
      "address": "0x8ac68",
      "titles": [
        {
          "address": "0x8ac68",
          "title": "rule-mock: chain exists for reachable handler fromSetIpMacBind"
        }
      ]
    },
    {
      "name": "formWifiBasicSet",
      "address": "0x911b4",
      "titles": [
        {
          "address": "0x911b4",
          "title": "rule-mock: chain exists for reachable handler formWifiBasicSet"
        }
      ]
    },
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
      "name": "GetParentControlInfo",
      "address": "0x835ec",
      "titles": [
        {
          "address": "0x835ec",
          "title": "rule-mock: chain exists for reachable handler GetParentControlInfo"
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
      "name": "formWriteFacMac",
      "address": "0x45040",
      "titles": [
        {
          "address": "0x45040",
          "title": "rule-mock: chain exists for reachable handler formWriteFacMac"
        }
      ]
    },
    {
      "name": "fromWizardHandle",
      "address": "0x5025c",
      "titles": [
        {
          "address": "0x5025c",
          "title": "rule-mock: chain exists for reachable handler fromWizardHandle"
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
      "name": "formSetVirtualSer",
      "address": "0x76a4c",
      "titles": [
        {
          "address": "0x76a4c",
          "title": "rule-mock: chain exists for reachable handler formSetVirtualSer"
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
| formSetFirewallCfg | 0xac4d0 | Y |  | ✓ | completed | supported | 2/6 | 14904 | 0.7 |
| formSetPPTPUserList | 0xb77c4 | Y |  | ✓ | completed | supported | 2/6 | 13650 | 0.7 |
| aspTendaGetStatus | 0x46928 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x4f6c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouterStatus | 0x5d688 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x62c1c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 2/6 | 14230 | 0.7 |
| saveParentControlInfo | 0x856d4 |  |  | FP | completed | supported | 2/6 | 14942 | 0.7 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetIpMacBind | 0x8ac68 |  |  | FP | completed | supported | 2/6 | 14209 | 0.7 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/6 | 11674 | 0.7 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 2/6 | 12937 | 0.7 |
| formWifiBasicSet | 0x911b4 |  |  | FP | completed | supported | 2/6 | 16265 | 0.7 |
| fromSetWirelessRepeat | 0xa1258 | Y |  | ✓ | completed | supported | 2/6 | 14841 | 0.8 |
| setSmartPowerManagement | 0xb3770 | Y |  | ✓ | completed | supported | 2/6 | 12199 | 0.7 |
| formGetPPTPServer | 0xb8578 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x2f240 | Y |  | ✓ | completed | supported | 2/6 | 14358 | 0.7 |
| FUN_0003e61c | 0x3e61c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysStatusHandle | 0x560d0 |  |  | FP | completed | supported | 2/6 | 10197 | 0.7 |
| formGetAllWanInfo | 0x56584 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPortStatus | 0x56a74 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSystemStatus | 0x57f84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x5ee18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDeviceDetail | 0x60324 |  |  | FP | completed | supported | 2/6 | 14281 | 0.7 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 2/6 | 13160 | 0.7 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 2/6 | 10800 | 0.7 |
| formSetQosBand | 0x6291c | Y |  | ✓ | completed | supported | 2/6 | 12929 | 0.7 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_internet_set | 0x66814 |  |  | FP | completed | supported | 2/6 | 11593 | 0.7 |
| GetProduct | 0x67690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x76b6c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouteStatic | 0x78aa0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetAutoQosInfo | 0x80160 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| GetParentControlInfo | 0x835ec |  |  | FP | completed | supported | 2/6 | 10557 | 0.7 |
| delParentControlOneInfo | 0x86a18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x87564 |  |  | FP | completed | supported | 2/6 | 12985 | 0.7 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/6 | 10704 | 0.7 |
| fromGetSysTime | 0x8bdac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSchedWifi | 0x8d754 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| initWifiMacFilter | 0x94dcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMacFilterGet | 0x95e5c |  |  | FP | completed | supported | 2/6 | 11707 | 0.7 |
| formStartWifiWps | 0x9c2bc |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x9f840 |  |  | FP | completed | supported | 2/6 | 13870 | 0.7 |
| fromsetApModeCfg | 0xa0cac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUsbCfg | 0xa67a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetFirewallCfg | 0xad170 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIptv | 0xb032c | Y |  | ✓ | completed | supported | 2/6 | 12065 | 0.7 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetRebootTimer | 0xb2584 | Y |  | ✓ | completed | supported | 2/6 | 12358 | 0.7 |
| formSetPPTPServer | 0xb713c | Y |  | ✓ | completed | supported | 2/6 | 11913 | 0.7 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0xc3548 |  |  | FP | completed | supported | 2/6 | 16366 | 0.7 |
| formDelMacfilterRule | 0xc4be8 |  |  | FP | completed | supported | 2/6 | 14828 | 0.7 |
| FUN_0002a6f0 | 0x2a6f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0003bcb0 | 0x3bcb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mNatGetStatic | 0x43d18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspmGetIPRate | 0x44210 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formMfgTest | 0x44624 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 2/6 | 13321 | 0.7 |
| aspGetifnlist | 0x44e3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWriteFacMac | 0x45040 |  |  | FP | completed | supported | 2/6 | 9480 | 0.7 |
| formTendaModelStatus | 0x4eed0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formQuickIndex | 0x4fd88 | Y |  | ✓ | completed | supported | 2/6 | 10497 | 0.7 |
| fromWizardHandle | 0x5025c |  |  | FP | completed | supported | 2/6 | 16272 | 0.7 |
| fromAdvSetLanip | 0x53014 | Y |  | ✓ | completed | supported | 2/6 | 16341 | 0.7 |
| formAdvGetLanIp | 0x5425c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysInfo | 0x55878 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanStatus | 0x55ea4 |  |  | FP | completed | supported | 2/6 | 10072 | 0.7 |
| formGetWanStatistic | 0x562a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x5d4dc |  |  | FP | completed | supported | 2/6 | 9942 | 0.7 |
| formSetDeviceName | 0x6100c | Y |  | ✓ | completed | supported | 2/6 | 12519 | 0.7 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanParameter | 0x71958 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getAdvanceStatus | 0x727e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetMacMtuWan | 0x744f4 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSafeWanWebMan | 0x74f60 | Y |  | ✓ | completed | supported | 2/6 | 10133 | 0.7 |
| mDMZSetCfg | 0x755a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00075ac8 | 0x75ac8 |  |  | FP | completed | supported | 2/6 | 10297 | 0.7 |
| formSetVirtualSer | 0x76a4c |  |  | FP | completed | supported | 2/6 | 10563 | 0.7 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 2/6 | 9825 | 0.7 |
| formNatSet | 0x771e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 2/6 | 11965 | 0.7 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 2/6 | 10218 | 0.7 |
| fromSysToolChangePwd | 0x7a5dc |  |  | FP | completed | supported | 2/6 | 11113 | 0.7 |
| getParentControlAllInfo | 0x86530 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x87b30 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromDhcpSetSer | 0x87f2c |  |  | FP | completed | supported | 2/6 | 10610 | 0.7 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolTime | 0x8b34c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getDnsCheck | 0x8c418 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| add_white_node | 0x8c7d8 |  |  | FP | completed | supported | 2/6 | 10777 | 0.7 |
| formGetSchedLed | 0x8e4b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formBulletinSet | 0x8e940 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x92f60 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| addWifiMacFilter | 0x955ec | Y |  | ✓ | completed | supported | 2/6 | 12303 | 0.7 |
| delWifiMacFilter | 0x95a24 |  |  | FP | completed | supported | 2/6 | 11385 | 0.7 |
| formWifiMacFilterSet | 0x963f4 |  |  | FP | completed | supported | 2/6 | 12394 | 0.7 |
| formWifiRadioSet | 0x971fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x98070 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatisticClear | 0x98f3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiWpsStart | 0x9a42c | Y |  | ✓ | completed | supported | 2/6 | 10404 | 0.7 |
| formWifiWpsOOB | 0x9b798 | Y |  | ✓ | completed | supported | 2/6 | 10879 | 0.7 |
| formSetWifiWps | 0x9c0e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWrlStatus | 0xa4328 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSambaConf | 0xa5380 | Y |  | ✓ | completed | supported | 2/6 | 10526 | 0.7 |
| formsetUsbUnload | 0xa66e8 | Y |  | ✓ | completed | supported | 2/6 | 9532 | 0.7 |
| formExpandDlnaFile | 0xb1984 | Y |  | ✓ | completed | supported | 2/6 | 11709 | 0.8 |
| formDLNAserver | 0xb1fdc |  |  | FP | completed | supported | 2/6 | 12089 | 0.8 |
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

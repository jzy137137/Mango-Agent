# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 22:54:07
- label: `blind-ranked-ac18-ghidra-rule-handlers`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd` (sha `addecb1e2d5e7bef...`)
- selection: role=`handler`, offset=0, limit=None
- per-candidate: focus=`general`, objective=`fast`, max_rounds=None, max_tools=None

## Summary

```json
{
  "selected_candidates": 197,
  "truth_in_selected": 32,
  "negatives_in_selected": 4,
  "processed": 197,
  "prefiltered_candidates": 141,
  "api_processed": 56,
  "completed": 56,
  "model_error": 0,
  "truth_supported": 30,
  "truth_in_processed": 32,
  "recall_over_processed_truth": 0.9375,
  "truth_n": 33,
  "cve_n": 52,
  "recall_over_selected_truth": 0.9375,
  "recall_over_all_truth": 0.9091,
  "recall_over_all_truth35": null,
  "cves_supported": 46,
  "cve_recall_over_all": 0.8846,
  "cve_recall_over_43": null,
  "supported_candidates_total": 56,
  "non_truth_supported": 26,
  "precision_relative_nvd": 0.5357,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 0.57,
  "mean_tool_calls": 1.71,
  "total_model_requests": 112,
  "total_tokens": 686055,
  "total_seconds_wall": 57.1,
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
    "formSetMacFilterCfg",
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
    "formSetSchedLed",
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
    },
    {
      "name": "formWanParameterSetting",
      "address": "0x70440",
      "titles": [
        {
          "address": "0x70440",
          "title": "rule-mock: chain exists for reachable handler formWanParameterSetting"
        }
      ]
    },
    {
      "name": "FUN_00088234",
      "address": "0x88234",
      "titles": [
        {
          "address": "0x88234",
          "title": "rule-mock: chain exists for reachable handler FUN_00088234"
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
| formSetFirewallCfg | 0xac4d0 | Y |  | ✓ | completed | supported | 2/6 | 14912 | 1.1 |
| formSetPPTPUserList | 0xb77c4 | Y |  | ✓ | completed | supported | 2/6 | 13658 | 1.1 |
| aspTendaGetStatus | 0x46928 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x4f6c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouterStatus | 0x5d688 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x62c1c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 2/6 | 14238 | 1.1 |
| saveParentControlInfo | 0x856d4 |  |  | FP | completed | supported | 2/6 | 14950 | 1.0 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetIpMacBind | 0x8ac68 |  |  | FP | completed | supported | 2/6 | 14213 | 1.0 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/6 | 11681 | 1.0 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 2/6 | 12943 | 1.0 |
| formWifiBasicSet | 0x911b4 |  |  | FP | completed | supported | 2/6 | 16271 | 1.0 |
| fromSetWirelessRepeat | 0xa1258 | Y |  | ✓ | completed | supported | 2/6 | 14845 | 1.0 |
| setSmartPowerManagement | 0xb3770 | Y |  | ✓ | completed | supported | 2/6 | 12204 | 1.0 |
| formGetPPTPServer | 0xb8578 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x2f240 | Y |  | ✓ | completed | supported | 2/6 | 14364 | 1.0 |
| FUN_0003e61c | 0x3e61c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysStatusHandle | 0x560d0 |  |  | FP | completed | supported | 2/6 | 10202 | 1.0 |
| formGetAllWanInfo | 0x56584 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPortStatus | 0x56a74 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSystemStatus | 0x57f84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x5ee18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDeviceDetail | 0x60324 |  |  | FP | completed | supported | 2/6 | 14285 | 1.2 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 2/6 | 13165 | 1.1 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 2/6 | 10804 | 1.1 |
| formSetQosBand | 0x6291c | Y |  | ✓ | completed | supported | 2/6 | 12933 | 1.0 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_internet_set | 0x66814 |  |  | FP | completed | supported | 2/6 | 11599 | 1.0 |
| GetProduct | 0x67690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x76b6c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouteStatic | 0x78aa0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetAutoQosInfo | 0x80160 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| GetParentControlInfo | 0x835ec |  |  | FP | completed | supported | 2/6 | 10561 | 1.1 |
| delParentControlOneInfo | 0x86a18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x87564 |  |  | FP | completed | supported | 2/6 | 12993 | 1.0 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/6 | 10712 | 1.0 |
| fromGetSysTime | 0x8bdac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSchedWifi | 0x8d754 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| initWifiMacFilter | 0x94dcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMacFilterGet | 0x95e5c |  |  | FP | completed | supported | 2/6 | 11714 | 1.2 |
| formStartWifiWps | 0x9c2bc |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x9f840 |  |  | FP | completed | supported | 2/6 | 13875 | 1.0 |
| fromsetApModeCfg | 0xa0cac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUsbCfg | 0xa67a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetFirewallCfg | 0xad170 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIptv | 0xb032c | Y |  | ✓ | completed | supported | 2/6 | 12071 | 1.0 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetRebootTimer | 0xb2584 | Y |  | ✓ | completed | supported | 2/6 | 12364 | 1.0 |
| formSetPPTPServer | 0xb713c | Y |  | ✓ | completed | supported | 2/6 | 11920 | 1.0 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0xc3548 |  |  | FP | completed | supported | 2/6 | 16373 | 1.0 |
| formDelMacfilterRule | 0xc4be8 |  |  | FP | completed | supported | 2/6 | 14832 | 1.0 |
| FUN_0002a6f0 | 0x2a6f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0003bcb0 | 0x3bcb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mNatGetStatic | 0x43d18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspmGetIPRate | 0x44210 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formMfgTest | 0x44624 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 2/6 | 13330 | 1.0 |
| aspGetifnlist | 0x44e3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWriteFacMac | 0x45040 |  |  | FP | completed | supported | 2/6 | 9484 | 1.0 |
| formTendaModelStatus | 0x4eed0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formQuickIndex | 0x4fd88 | Y |  | ✓ | completed | supported | 2/6 | 10505 | 1.0 |
| fromWizardHandle | 0x5025c |  |  | FP | completed | supported | 2/6 | 16278 | 1.0 |
| fromAdvSetLanip | 0x53014 | Y |  | ✓ | completed | supported | 2/6 | 16348 | 1.0 |
| formAdvGetLanIp | 0x5425c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysInfo | 0x55878 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanStatus | 0x55ea4 |  |  | FP | completed | supported | 2/6 | 10080 | 1.0 |
| formGetWanStatistic | 0x562a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x5d4dc |  |  | FP | completed | supported | 2/6 | 9948 | 1.0 |
| formSetDeviceName | 0x6100c | Y |  | ✓ | completed | supported | 2/6 | 12526 | 1.0 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanParameter | 0x71958 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getAdvanceStatus | 0x727e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetMacMtuWan | 0x744f4 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSafeWanWebMan | 0x74f60 | Y |  | ✓ | completed | supported | 2/6 | 10138 | 1.0 |
| mDMZSetCfg | 0x755a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00075ac8 | 0x75ac8 |  |  | FP | completed | supported | 2/6 | 10303 | 1.0 |
| formSetVirtualSer | 0x76a4c |  |  | FP | completed | supported | 2/6 | 10569 | 1.0 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 2/6 | 9831 | 1.0 |
| formNatSet | 0x771e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 2/6 | 11975 | 1.0 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 2/6 | 10224 | 1.0 |
| fromSysToolChangePwd | 0x7a5dc |  |  | FP | completed | supported | 2/6 | 11121 | 1.0 |
| getParentControlAllInfo | 0x86530 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x87b30 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromDhcpSetSer | 0x87f2c |  |  | FP | completed | supported | 2/6 | 10619 | 1.0 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolTime | 0x8b34c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getDnsCheck | 0x8c418 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| add_white_node | 0x8c7d8 |  |  | FP | completed | supported | 2/6 | 10784 | 1.0 |
| formGetSchedLed | 0x8e4b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formBulletinSet | 0x8e940 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x92f60 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| addWifiMacFilter | 0x955ec | Y |  | ✓ | completed | supported | 2/6 | 12311 | 1.0 |
| delWifiMacFilter | 0x95a24 |  |  | FP | completed | supported | 2/6 | 11392 | 1.0 |
| formWifiMacFilterSet | 0x963f4 |  |  | FP | completed | supported | 2/6 | 12401 | 1.0 |
| formWifiRadioSet | 0x971fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x98070 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatisticClear | 0x98f3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiWpsStart | 0x9a42c | Y |  | ✓ | completed | supported | 2/6 | 10413 | 1.0 |
| formWifiWpsOOB | 0x9b798 | Y |  | ✓ | completed | supported | 2/6 | 10886 | 1.0 |
| formSetWifiWps | 0x9c0e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWrlStatus | 0xa4328 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSambaConf | 0xa5380 | Y |  | ✓ | completed | supported | 2/6 | 10534 | 1.0 |
| formsetUsbUnload | 0xa66e8 | Y |  | ✓ | completed | supported | 2/6 | 9538 | 1.0 |
| formExpandDlnaFile | 0xb1984 | Y |  | ✓ | completed | supported | 2/6 | 11716 | 1.1 |
| formDLNAserver | 0xb1fdc |  |  | FP | completed | supported | 2/6 | 11708 | 1.0 |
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
| formWanParameterSetting | 0x70440 |  |  | FP | completed | supported | 2/6 | 10320 | 1.0 |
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
| FUN_00088234 | 0x88234 |  |  | FP | completed | supported | 2/6 | 11030 | 1.0 |
| formGetDhcpServer | 0x8850c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formTendaGetDhcpClients | 0x894d4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formTendaGetGuestDhcpClients | 0x898d0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| setDnsCheck | 0x8c1e4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSchedLed | 0x8dfa8 | Y |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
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
| formSetMacFilterCfg | 0xc0778 | Y |  | ✓ | completed | supported | 2/6 | 15061 | 1.0 |
| formGetMacfilterRuleList | 0xc61ac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |

## Notes

- Blind: candidates are discovered from candidate_queue and filtered by the tool's own entry_role=handler; no truth is passed to the agent.
- Per-candidate task only gives the discovered candidate name/address and a generic focus=general question.
- precision_relative_nvd = truth candidates with supported finding / all candidates with supported finding; non-truth supported may include real bugs not in NVD truth.
- If selection is partial (limit N), recall_over_selected_truth is the honest rate for that subset; recall_over_all_truth is a lower-bound projection.

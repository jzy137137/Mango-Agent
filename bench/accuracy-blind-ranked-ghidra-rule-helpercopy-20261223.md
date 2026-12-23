# AC15 Blind Ranked-Candidate Mining Eval

- date: 2026-12-23 20:49:37
- label: `blind-ranked-ghidra-rule-helpercopy`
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
  "prefiltered_candidates": 72,
  "api_processed": 53,
  "completed": 53,
  "model_error": 0,
  "truth_supported": 35,
  "truth_in_processed": 35,
  "recall_over_processed_truth": 1.0,
  "recall_over_selected_truth": 1.0,
  "recall_over_all_truth35": 1.0,
  "cves_supported": 43,
  "cve_recall_over_43": 1.0,
  "supported_candidates_total": 53,
  "non_truth_supported": 18,
  "precision_relative_nvd": 0.6604,
  "negative_hits": 0,
  "negative_fpr": 0.0,
  "mean_rounds": 0.85,
  "mean_tool_calls": 2.54,
  "total_model_requests": 106,
  "total_tokens": 650261,
  "total_seconds_wall": 51.7,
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
  "truth_missed_names": [],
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
| formSetFirewallCfg | 0xac4d0 | Y |  | ✓ | completed | supported | 2/6 | 14923 | 1.0 |
| formSetPPTPUserList | 0xb77c4 | Y |  | ✓ | completed | supported | 2/6 | 13670 | 1.0 |
| aspTendaGetStatus | 0x46928 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| TendaTelnet | 0x4f6c4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouterStatus | 0x5d688 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetQosBand | 0x62c1c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_wifi_set | 0x66d78 | Y |  | ✓ | completed | supported | 2/6 | 14248 | 1.0 |
| saveParentControlInfo | 0x856d4 | Y |  | ✓ | completed | supported | 2/6 | 14960 | 1.0 |
| fromGetIpMacBind | 0x89ce8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetIpMacBind | 0x8ac68 | Y |  | ✓ | completed | supported | 2/6 | 14226 | 1.0 |
| fromSetSysTime | 0x8b820 | Y |  | ✓ | completed | supported | 2/6 | 11693 | 1.0 |
| setSchedWifi | 0x8d1cc | Y |  | ✓ | completed | supported | 2/6 | 12955 | 1.0 |
| formWifiBasicSet | 0x911b4 | Y |  | ✓ | completed | supported | 2/6 | 16283 | 1.0 |
| fromSetWirelessRepeat | 0xa1258 | Y |  | ✓ | completed | supported | 2/6 | 14858 | 1.1 |
| setSmartPowerManagement | 0xb3770 | Y |  | ✓ | completed | supported | 2/6 | 12219 | 1.0 |
| formGetPPTPServer | 0xb8578 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| R7WebsSecurityHandler | 0x2f240 | Y |  | ✓ | completed | supported | 2/6 | 14376 | 1.0 |
| FUN_0003e61c | 0x3e61c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysStatusHandle | 0x560d0 |  |  | FP | completed | supported | 2/6 | 10214 | 1.0 |
| formGetAllWanInfo | 0x56584 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetPortStatus | 0x56a74 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSystemStatus | 0x57f84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetOnlineList | 0x5ee18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDeviceDetail | 0x60324 |  |  | FP | completed | supported | 2/6 | 14299 | 1.0 |
| formSetClientState | 0x611d4 | Y |  | ✓ | completed | supported | 2/6 | 13178 | 0.9 |
| formSetSpeedWan | 0x61544 | Y |  | ✓ | completed | supported | 2/6 | 10818 | 0.9 |
| formSetQosBand | 0x6291c | Y |  | ✓ | completed | supported | 2/6 | 12948 | 1.0 |
| formGetParentCtrlList | 0x63bd8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_pppoe_set | 0x6664c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| form_fast_setting_internet_set | 0x66814 |  |  | FP | completed | supported | 2/6 | 11611 | 1.0 |
| GetProduct | 0x67690 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetVirtualSer | 0x76b6c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetRouteStatic | 0x78aa0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetAutoQosInfo | 0x80160 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| GetParentControlInfo | 0x835ec | Y |  | ✓ | completed | supported | 2/6 | 10575 | 1.0 |
| delParentControlOneInfo | 0x86a18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetParentControlEnable | 0x87564 |  |  | FP | completed | supported | 2/6 | 13004 | 1.0 |
| fromDhcpListClient | 0x88950 | Y |  | ✓ | completed | supported | 2/6 | 10723 | 1.0 |
| fromGetSysTime | 0x8bdac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getSchedWifi | 0x8d754 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| initWifiMacFilter | 0x94dcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMacFilterGet | 0x95e5c |  |  | FP | completed | supported | 2/6 | 11724 | 1.0 |
| formStartWifiWps | 0x9c2bc |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetWifiGusetBasic | 0x9f840 |  |  | FP | completed | supported | 2/6 | 13889 | 1.0 |
| fromsetApModeCfg | 0xa0cac |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWirelessRepeat | 0xa3228 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetUsbCfg | 0xa67a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetDdosDefenceList | 0xabfb8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetFirewallCfg | 0xad170 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetIptv | 0xb032c | Y |  | ✓ | completed | supported | 2/6 | 12082 | 1.0 |
| getDLNAserverCfg | 0xb0e70 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetRebootTimer | 0xb2584 |  |  | FP | completed | supported | 2/6 | 12376 | 1.0 |
| formSetPPTPServer | 0xb713c | Y |  | ✓ | completed | supported | 2/6 | 11931 | 0.9 |
| formgetPptpOnlineClient | 0xb945c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formAddMacfilterRule | 0xc3548 |  |  | FP | completed | supported | 2/6 | 16385 | 0.9 |
| formDelMacfilterRule | 0xc4be8 |  |  | FP | completed | supported | 2/6 | 14846 | 0.9 |
| FUN_0002a6f0 | 0x2a6f0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_0003bcb0 | 0x3bcb0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| mNatGetStatic | 0x43d18 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| aspmGetIPRate | 0x44210 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formMfgTest | 0x44624 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetCfm | 0x448a4 | Y |  | ✓ | completed | supported | 2/6 | 13343 | 0.9 |
| aspGetifnlist | 0x44e3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWriteFacMac | 0x45040 | Y |  | ✓ | completed | supported | 2/6 | 9498 | 0.9 |
| formTendaModelStatus | 0x4eed0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formQuickIndex | 0x4fd88 | Y |  | ✓ | completed | supported | 2/6 | 10515 | 0.9 |
| fromWizardHandle | 0x5025c | Y |  | ✓ | completed | supported | 2/6 | 16290 | 1.0 |
| fromAdvSetLanip | 0x53014 | Y |  | ✓ | completed | supported | 2/6 | 16359 | 1.0 |
| formAdvGetLanIp | 0x5425c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysInfo | 0x55878 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanStatus | 0x55ea4 |  |  | FP | completed | supported | 2/6 | 10089 | 1.0 |
| formGetWanStatistic | 0x562a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formsetNotUpgrade | 0x5d4dc |  |  | FP | completed | supported | 2/6 | 9960 | 1.0 |
| formSetDeviceName | 0x6100c | Y |  | ✓ | completed | supported | 2/6 | 12535 | 1.0 |
| form_fast_setting_pppoe_get | 0x65fcc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanConnectStatus | 0x661e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetWanParameter | 0x71958 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getAdvanceStatus | 0x727e0 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromAdvSetMacMtuWan | 0x744f4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSafeWanWebMan | 0x74f60 | Y |  | ✓ | completed | supported | 2/6 | 10152 | 1.0 |
| mDMZSetCfg | 0x755a4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| FUN_00075ac8 | 0x75ac8 |  |  | FP | completed | supported | 2/6 | 10314 | 1.0 |
| formSetVirtualSer | 0x76a4c | Y |  | ✓ | completed | supported | 2/6 | 10582 | 0.9 |
| fromNatStaticSetting | 0x76f7c | Y |  | ✓ | completed | supported | 2/6 | 9841 | 0.9 |
| formNatSet | 0x771e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSysToolDDNS | 0x772b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formGetSysToolDDNS | 0x77c84 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSetRouteStatic | 0x78784 | Y |  | ✓ | completed | supported | 2/6 | 11984 | 1.0 |
| fromAddressNat | 0x79dbc | Y |  | ✓ | completed | supported | 2/6 | 10234 | 1.0 |
| fromSysToolChangePwd | 0x7a5dc |  |  | FP | completed | supported | 2/6 | 11127 | 0.9 |
| getParentControlAllInfo | 0x86530 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUpnp | 0x87b30 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromDhcpSetSer | 0x87f2c |  |  | FP | completed | supported | 2/6 | 10629 | 1.0 |
| aspTendaGetDhcpClients | 0x88ba8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromSysToolTime | 0x8b34c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| getDnsCheck | 0x8c418 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| add_white_node | 0x8c7d8 |  |  | FP | completed | supported | 2/6 | 10794 | 1.0 |
| formGetSchedLed | 0x8e4b4 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formBulletinSet | 0x8e940 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiMultiSsid | 0x8f4f8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiApScan | 0x92f60 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| addWifiMacFilter | 0x955ec | Y |  | ✓ | completed | supported | 2/6 | 12323 | 1.0 |
| delWifiMacFilter | 0x95a24 |  |  | FP | completed | supported | 2/6 | 11403 | 1.0 |
| formWifiMacFilterSet | 0x963f4 |  |  | FP | completed | supported | 2/6 | 12410 | 1.0 |
| formWifiRadioSet | 0x971fc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiPowerSet | 0x98070 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiStatisticClear | 0x98f3c |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestLists | 0x991dc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiDhcpGuestSet | 0x99674 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiWpsStart | 0x9a42c | Y |  | ✓ | completed | supported | 2/6 | 10423 | 1.0 |
| formWifiWpsOOB | 0x9b798 | Y |  | ✓ | completed | supported | 2/6 | 10897 | 0.9 |
| formSetWifiWps | 0x9c0e8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWifiGusetBasic | 0x9ffbc |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| fromGetWrlStatus | 0xa4328 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formWifiBeamformingSet | 0xa4ee8 |  |  |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetUsbPrint | 0xa50c4 |  | Y |  | prefiltered | insufficient_evidence | 0/0 | 0 | 0 |
| formSetSambaConf | 0xa5380 | Y |  | ✓ | completed | supported | 2/6 | 10548 | 1.0 |
| formsetUsbUnload | 0xa66e8 | Y |  | ✓ | completed | supported | 2/6 | 9550 | 0.9 |
| formExpandDlnaFile | 0xb1984 | Y |  | ✓ | completed | supported | 2/6 | 11728 | 1.0 |
| formDLNAserver | 0xb1fdc |  |  | FP | completed | supported | 2/6 | 11719 | 0.9 |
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

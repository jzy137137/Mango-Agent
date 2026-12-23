# Finding Accuracy Eval

- date: 2026-12-23 19:43:25
- label: `ghidra-rule-mock-prefilter2-test`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `cloud-agent`; objective: `fast`; escalate: False

## Summary

```json
{
  "truth_n": 35,
  "tp": 34,
  "fn": 1,
  "recall": 0.9714,
  "negatives_n": 5,
  "fp": 0,
  "tn": 5,
  "false_positive_rate": 0.0,
  "precision": 1.0,
  "f1": 0.9855,
  "supported_cases": 34,
  "evidence_verified_n": 34,
  "evidence_verified_rate": 1.0,
  "completed": 34,
  "errors": 0,
  "prefiltered_cases": 6,
  "api_cases": 34,
  "model_requests_total": 68,
  "prompt_tokens_total": 411982,
  "completion_tokens_total": 9656,
  "total_tokens_total": 421638,
  "seconds_total_wall": 28.4,
  "tool_calls_total": 204
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 12289 | explore-20261223-194326-216e52 |
| form_fast_setting_wifi_set | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 14215 | explore-20261223-194326-cd79bd |
| formExpandDlnaFile | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 11690 | explore-20261223-194326-04388d |
| formQuickIndex | overflow | prefiltered | insufficient_evidence | ✗ | - | 0/0 | 0 | 0 | - |
| formSetCfm | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 13306 | explore-20261223-194327-8f6a0e |
| formSetClientState | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 13138 | explore-20261223-194327-35c602 |
| formSetDeviceName | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 12500 | explore-20261223-194327-8ca70a |
| formSetFirewallCfg | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 14885 | explore-20261223-194328-f8d018 |
| formSetIptv | cmdi | completed | supported | ✓ | - | 2/6 | 0.8 | 12041 | explore-20261223-194328-f9c4b7 |
| formSetPPTPServer | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 11893 | explore-20261223-194328-edb986 |
| formSetPPTPUserList | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 13631 | explore-20261223-194328-f4f937 |
| formSetQosBand | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 12906 | explore-20261223-194328-0bdd89 |
| formSetSafeWanWebMan | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 10112 | explore-20261223-194329-cf7d4a |
| formSetSambaConf | cmdi | completed | supported | ✓ | - | 2/6 | 0.8 | 10502 | explore-20261223-194329-d8f3d6 |
| formSetSpeedWan | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 10781 | explore-20261223-194329-01d7c0 |
| formsetUsbUnload | cmdi | completed | supported | ✓ | - | 2/6 | 0.8 | 9506 | explore-20261223-194329-97bd0b |
| formSetVirtualSer | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 10543 | explore-20261223-194330-13a27b |
| formWifiBasicSet | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 16244 | explore-20261223-194330-a7917c |
| formWifiWpsOOB | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 10857 | explore-20261223-194330-c1e975 |
| formWifiWpsStart | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 10385 | explore-20261223-194331-492da6 |
| formWriteFacMac | cmdi | completed | supported | ✓ | - | 2/6 | 0.8 | 9452 | explore-20261223-194331-0e34ba |
| fromAddressNat | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 10200 | explore-20261223-194331-0a6898 |
| fromAdvSetLanip | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 16321 | explore-20261223-194332-1b6f69 |
| fromDhcpListClient | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 10684 | explore-20261223-194332-936ebc |
| fromNatStaticSetting | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 9804 | explore-20261223-194332-6eb325 |
| fromSetIpMacBind | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 14187 | explore-20261223-194333-a49fb7 |
| fromSetRouteStatic | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 11946 | explore-20261223-194333-74d704 |
| fromSetSysTime | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 11654 | explore-20261223-194333-682093 |
| fromSetWirelessRepeat | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 14821 | explore-20261223-194333-9749cb |
| fromWizardHandle | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 16250 | explore-20261223-194334-863915 |
| GetParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 10537 | explore-20261223-194334-b15f3a |
| R7WebsSecurityHandler | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 14338 | explore-20261223-194334-2713d3 |
| saveParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 14924 | explore-20261223-194334-8665d8 |
| setSchedWifi | overflow | completed | supported | ✓ | - | 2/6 | 0.9 | 12917 | explore-20261223-194334-71749f |
| setSmartPowerManagement | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 12179 | explore-20261223-194335-aa7b1b |
| formMfgTest | negative | prefiltered | insufficient_evidence | - | ✗ | 0/0 | 0 | 0 | - |
| formGetWanParameter | negative | prefiltered | insufficient_evidence | - | ✗ | 0/0 | 0 | 0 | - |
| formStartWifiWps | negative | prefiltered | insufficient_evidence | - | ✗ | 0/0 | 0 | 0 | - |
| formSetUsbPrint | negative | prefiltered | insufficient_evidence | - | ✗ | 0/0 | 0 | 0 | - |
| delay_restart_multiWAN | negative | prefiltered | insufficient_evidence | - | ✗ | 0/0 | 0 | 0 | - |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

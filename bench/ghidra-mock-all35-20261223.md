# Finding Accuracy Eval

- date: 2026-12-23 17:51:21
- label: `ghidra-mock-all35`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `cloud-agent`; objective: `fast`; escalate: False

## Summary

```json
{
  "truth_n": 35,
  "tp": 0,
  "fn": 35,
  "recall": 0.0,
  "negatives_n": 5,
  "fp": 0,
  "tn": 5,
  "false_positive_rate": 0.0,
  "precision": null,
  "f1": 0.0,
  "supported_cases": 0,
  "evidence_verified_n": 0,
  "evidence_verified_rate": null,
  "completed": 40,
  "errors": 0,
  "model_requests_total": 80,
  "prompt_tokens_total": 467240,
  "completion_tokens_total": 6690,
  "total_tokens_total": 473930,
  "seconds_total_wall": 25.1,
  "tool_calls_total": 240
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 12061 | explore-20261223-175122-430493 |
| form_fast_setting_wifi_set | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 13970 | explore-20261223-175122-889692 |
| formExpandDlnaFile | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 11462 | explore-20261223-175122-c975fc |
| formQuickIndex | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 9956 | explore-20261223-175122-cfdc36 |
| formSetCfm | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 13090 | explore-20261223-175122-2e0b5f |
| formSetClientState | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 12917 | explore-20261223-175122-74e173 |
| formSetDeviceName | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 12274 | explore-20261223-175123-97bafe |
| formSetFirewallCfg | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 14659 | explore-20261223-175123-ddb1d3 |
| formSetIptv | cmdi | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 11825 | explore-20261223-175123-b23c23 |
| formSetPPTPServer | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 11667 | explore-20261223-175123-e808c7 |
| formSetPPTPUserList | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 13403 | explore-20261223-175123-206014 |
| formSetQosBand | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 12689 | explore-20261223-175124-d4b29f |
| formSetSafeWanWebMan | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 9883 | explore-20261223-175124-52a68d |
| formSetSambaConf | cmdi | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 10282 | explore-20261223-175124-a5ff15 |
| formSetSpeedWan | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 10557 | explore-20261223-175124-20f5a2 |
| formsetUsbUnload | cmdi | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 9283 | explore-20261223-175125-a3bb7b |
| formSetVirtualSer | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 10314 | explore-20261223-175125-79feca |
| formWifiBasicSet | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 16019 | explore-20261223-175125-a4f684 |
| formWifiWpsOOB | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 10636 | explore-20261223-175125-878e9b |
| formWifiWpsStart | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 10161 | explore-20261223-175125-18c54c |
| formWriteFacMac | cmdi | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 9234 | explore-20261223-175125-da4e8a |
| fromAddressNat | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 9977 | explore-20261223-175126-501ad3 |
| fromAdvSetLanip | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 16098 | explore-20261223-175126-97463f |
| fromDhcpListClient | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 10458 | explore-20261223-175126-853d46 |
| fromNatStaticSetting | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 9573 | explore-20261223-175127-122a39 |
| fromSetIpMacBind | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 13965 | explore-20261223-175127-da42cc |
| fromSetRouteStatic | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 11719 | explore-20261223-175127-8ef075 |
| fromSetSysTime | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 11435 | explore-20261223-175127-f8e1ed |
| fromSetWirelessRepeat | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 14588 | explore-20261223-175127-0bdf33 |
| fromWizardHandle | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 16026 | explore-20261223-175127-ad17aa |
| GetParentControlInfo | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.7 | 10307 | explore-20261223-175128-ec00b5 |
| R7WebsSecurityHandler | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 14103 | explore-20261223-175128-a5d0d8 |
| saveParentControlInfo | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 14690 | explore-20261223-175128-7feb03 |
| setSchedWifi | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 12700 | explore-20261223-175129-0ebbac |
| setSmartPowerManagement | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 11944 | explore-20261223-175129-04e558 |
| formMfgTest | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.6 | 9485 | explore-20261223-175129-d69c2e |
| formGetWanParameter | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.7 | 12946 | explore-20261223-175129-80ff8b |
| formStartWifiWps | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.6 | 9182 | explore-20261223-175129-a122e9 |
| formSetUsbPrint | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.6 | 9238 | explore-20261223-175129-9d64bb |
| delay_restart_multiWAN | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.8 | 9154 | explore-20261223-175130-be8568 |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

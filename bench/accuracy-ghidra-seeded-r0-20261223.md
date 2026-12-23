# Finding Accuracy Eval

- date: 2026-12-23 19:53:10
- label: `accuracy-ghidra-seeded-r0`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `cloud-agent`; objective: `balanced`; escalate: False

## Summary

```json
{
  "truth_n": 35,
  "tp": 32,
  "fn": 3,
  "recall": 0.9143,
  "negatives_n": 5,
  "fp": 0,
  "tn": 5,
  "false_positive_rate": 0.0,
  "precision": 1.0,
  "f1": 0.9552,
  "supported_cases": 32,
  "evidence_verified_n": 32,
  "evidence_verified_rate": 1.0,
  "completed": 34,
  "errors": 0,
  "prefiltered_cases": 6,
  "api_cases": 34,
  "model_requests_total": 116,
  "prompt_tokens_total": 1122267,
  "completion_tokens_total": 46764,
  "total_tokens_total": 1169031,
  "seconds_total_wall": 386.9,
  "tool_calls_total": 325
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | supported | ✓ | - | 5/15 | 15.0 | 70108 | explore-20261223-195311-6b5b66 |
| form_fast_setting_wifi_set | overflow | completed | supported | ✓ | - | 2/7 | 6.0 | 19465 | explore-20261223-195311-76f588 |
| formExpandDlnaFile | overflow | completed | supported | ✓ | - | 3/7 | 13.3 | 24845 | explore-20261223-195311-35ccdb |
| formQuickIndex | overflow | prefiltered | insufficient_evidence | ✗ | - | 0/0 | 0 | 0 | - |
| formSetCfm | overflow | completed | supported | ✓ | - | 2/7 | 9.7 | 18936 | explore-20261223-195317-b9d14e |
| formSetClientState | overflow | completed | supported | ✓ | - | 3/10 | 10.7 | 30988 | explore-20261223-195324-78cd6f |
| formSetDeviceName | overflow | completed | supported | ✓ | - | 4/12 | 10.6 | 46334 | explore-20261223-195326-0b004b |
| formSetFirewallCfg | overflow | completed | supported | ✓ | - | 5/10 | 14.6 | 59822 | explore-20261223-195327-04f52f |
| formSetIptv | cmdi | completed | supported | ✓ | - | 2/7 | 6.5 | 17143 | explore-20261223-195335-4aa9f6 |
| formSetPPTPServer | overflow | completed | supported | ✓ | - | 2/7 | 7.1 | 16071 | explore-20261223-195337-0f4c2e |
| formSetPPTPUserList | overflow | completed | supported | ✓ | - | 4/12 | 14.0 | 46623 | explore-20261223-195341-c3533b |
| formSetQosBand | overflow | completed | supported | ✓ | - | 5/11 | 22.4 | 66857 | explore-20261223-195342-7bc705 |
| formSetSafeWanWebMan | overflow | completed | insufficient_evidence | ✗ | - | 6/16 | 14.5 | 45705 | explore-20261223-195344-963417 |
| formSetSambaConf | cmdi | completed | supported | ✓ | - | 2/7 | 9.8 | 13627 | explore-20261223-195355-27b179 |
| formSetSpeedWan | overflow | completed | supported | ✓ | - | 2/7 | 10.6 | 14360 | explore-20261223-195359-d8db47 |
| formsetUsbUnload | cmdi | completed | supported | ✓ | - | 6/11 | 13.3 | 37774 | explore-20261223-195404-9da494 |
| formSetVirtualSer | overflow | completed | supported | ✓ | - | 2/7 | 8.0 | 15398 | explore-20261223-195406-e021cf |
| formWifiBasicSet | overflow | completed | supported | ✓ | - | 4/10 | 15.9 | 65568 | explore-20261223-195409-923d19 |
| formWifiWpsOOB | overflow | completed | supported | ✓ | - | 4/12 | 8.8 | 31392 | explore-20261223-195413-54a5d7 |
| formWifiWpsStart | overflow | completed | supported | ✓ | - | 2/7 | 7.7 | 13097 | explore-20261223-195418-54a589 |
| formWriteFacMac | cmdi | completed | supported | ✓ | - | 3/9 | 11.9 | 17733 | explore-20261223-195422-ae6435 |
| fromAddressNat | overflow | completed | supported | ✓ | - | 3/9 | 11.2 | 21617 | explore-20261223-195425-b13fb2 |
| fromAdvSetLanip | overflow | completed | supported | ✓ | - | 6/14 | 12.2 | 77590 | explore-20261223-195426-225717 |
| fromDhcpListClient | overflow | completed | supported | ✓ | - | 2/7 | 9.0 | 13809 | explore-20261223-195434-67ce37 |
| fromNatStaticSetting | overflow | completed | supported | ✓ | - | 2/7 | 9.5 | 12318 | explore-20261223-195437-0d56d0 |
| fromSetIpMacBind | overflow | completed | supported | ✓ | - | 4/10 | 12.4 | 41625 | explore-20261223-195438-62b5be |
| fromSetRouteStatic | overflow | completed | supported | ✓ | - | 2/7 | 9.7 | 18236 | explore-20261223-195443-e9c1ec |
| fromSetSysTime | overflow | completed | supported | ✓ | - | 2/7 | 11.9 | 16049 | explore-20261223-195446-f586c7 |
| fromSetWirelessRepeat | overflow | completed | supported | ✓ | - | 6/12 | 13.9 | 85700 | explore-20261223-195450-11fdcb |
| fromWizardHandle | overflow | completed | insufficient_evidence | ✗ | - | 2/7 | 7.4 | 23064 | explore-20261223-195453-f2f9fb |
| GetParentControlInfo | overflow | completed | supported | ✓ | - | 5/14 | 10.8 | 43074 | explore-20261223-195458-a52d96 |
| R7WebsSecurityHandler | overflow | completed | supported | ✓ | - | 4/13 | 11.0 | 47347 | explore-20261223-195500-48bf1e |
| saveParentControlInfo | overflow | completed | supported | ✓ | - | 3/9 | 11.2 | 36471 | explore-20261223-195504-b5c1ae |
| setSchedWifi | overflow | completed | supported | ✓ | - | 4/11 | 14.1 | 43462 | explore-20261223-195508-70ed9d |
| setSmartPowerManagement | overflow | completed | supported | ✓ | - | 2/7 | 12.2 | 16823 | explore-20261223-195511-830f35 |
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

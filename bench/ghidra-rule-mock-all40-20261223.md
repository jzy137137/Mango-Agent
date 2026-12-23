# Finding Accuracy Eval

- date: 2026-12-23 18:48:21
- label: `ghidra-rule-mock-all40-v4`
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
  "completed": 40,
  "errors": 0,
  "model_requests_total": 80,
  "prompt_tokens_total": 471660,
  "completion_tokens_total": 10657,
  "total_tokens_total": 482317,
  "seconds_total_wall": 100.7,
  "tool_calls_total": 240
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | supported | ✓ | - | 2/6 | 2.7 | 12292 | explore-20261223-184823-2fc89a |
| form_fast_setting_wifi_set | overflow | completed | supported | ✓ | - | 2/6 | 2.9 | 14215 | explore-20261223-184823-2b7dfc |
| formExpandDlnaFile | overflow | completed | supported | ✓ | - | 2/6 | 2.9 | 11695 | explore-20261223-184823-034572 |
| formQuickIndex | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 2.9 | 10059 | explore-20261223-184826-30ec63 |
| formSetCfm | overflow | completed | supported | ✓ | - | 2/6 | 3.4 | 13309 | explore-20261223-184826-4da967 |
| formSetClientState | overflow | completed | supported | ✓ | - | 2/6 | 3.4 | 13147 | explore-20261223-184826-1d5213 |
| formSetDeviceName | overflow | completed | supported | ✓ | - | 2/6 | 3.2 | 12499 | explore-20261223-184829-345bce |
| formSetFirewallCfg | overflow | completed | supported | ✓ | - | 2/6 | 3.2 | 14884 | explore-20261223-184829-cff69c |
| formSetIptv | cmdi | completed | supported | ✓ | - | 2/6 | 3.1 | 12041 | explore-20261223-184829-4b3e26 |
| formSetPPTPServer | overflow | completed | supported | ✓ | - | 2/6 | 2.8 | 11894 | explore-20261223-184832-0fe763 |
| formSetPPTPUserList | overflow | completed | supported | ✓ | - | 2/6 | 2.7 | 13632 | explore-20261223-184832-f51dbb |
| formSetQosBand | overflow | completed | supported | ✓ | - | 2/6 | 2.6 | 12907 | explore-20261223-184832-81cdbe |
| formSetSafeWanWebMan | overflow | completed | supported | ✓ | - | 2/6 | 2.6 | 10115 | explore-20261223-184835-035133 |
| formSetSambaConf | cmdi | completed | supported | ✓ | - | 2/6 | 2.6 | 10504 | explore-20261223-184835-8e80ff |
| formSetSpeedWan | overflow | completed | supported | ✓ | - | 2/6 | 2.6 | 10779 | explore-20261223-184835-856441 |
| formsetUsbUnload | cmdi | completed | supported | ✓ | - | 2/6 | 2.8 | 9504 | explore-20261223-184837-26ccf3 |
| formSetVirtualSer | overflow | completed | supported | ✓ | - | 2/6 | 2.8 | 10542 | explore-20261223-184838-192b29 |
| formWifiBasicSet | overflow | completed | supported | ✓ | - | 2/6 | 3.0 | 16246 | explore-20261223-184838-801909 |
| formWifiWpsOOB | overflow | completed | supported | ✓ | - | 2/6 | 3.0 | 10859 | explore-20261223-184840-378bd5 |
| formWifiWpsStart | overflow | completed | supported | ✓ | - | 2/6 | 2.7 | 10387 | explore-20261223-184841-442ec6 |
| formWriteFacMac | cmdi | completed | supported | ✓ | - | 2/6 | 2.8 | 9456 | explore-20261223-184841-810794 |
| fromAddressNat | overflow | completed | supported | ✓ | - | 2/6 | 2.3 | 10200 | explore-20261223-184843-871179 |
| fromAdvSetLanip | overflow | completed | supported | ✓ | - | 2/6 | 2.3 | 16322 | explore-20261223-184843-92ec8e |
| fromDhcpListClient | overflow | completed | supported | ✓ | - | 2/6 | 2.2 | 10685 | explore-20261223-184843-f5141b |
| fromNatStaticSetting | overflow | completed | supported | ✓ | - | 2/6 | 2.4 | 9805 | explore-20261223-184845-e845c3 |
| fromSetIpMacBind | overflow | completed | supported | ✓ | - | 2/6 | 2.3 | 14189 | explore-20261223-184845-0da183 |
| fromSetRouteStatic | overflow | completed | supported | ✓ | - | 2/6 | 2.2 | 11948 | explore-20261223-184845-1648db |
| fromSetSysTime | overflow | completed | supported | ✓ | - | 2/6 | 2.2 | 11656 | explore-20261223-184848-f2363c |
| fromSetWirelessRepeat | overflow | completed | supported | ✓ | - | 2/6 | 2.3 | 14820 | explore-20261223-184848-c9048c |
| fromWizardHandle | overflow | completed | supported | ✓ | - | 2/6 | 2.2 | 16252 | explore-20261223-184848-e571ed |
| GetParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 1.9 | 10536 | explore-20261223-184850-eb7ab9 |
| R7WebsSecurityHandler | overflow | completed | supported | ✓ | - | 2/6 | 1.8 | 14338 | explore-20261223-184850-040e18 |
| saveParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 2.0 | 14924 | explore-20261223-184850-3c8ae8 |
| setSchedWifi | overflow | completed | supported | ✓ | - | 2/6 | 1.9 | 12919 | explore-20261223-184851-aceda5 |
| setSmartPowerManagement | overflow | completed | supported | ✓ | - | 2/6 | 1.9 | 12181 | explore-20261223-184852-748704 |
| formMfgTest | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 2.0 | 9586 | explore-20261223-184852-16b3ee |
| formGetWanParameter | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 2.0 | 13065 | explore-20261223-184853-d6ce7c |
| formStartWifiWps | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 1.9 | 9298 | explore-20261223-184853-3730e1 |
| formSetUsbPrint | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 1.8 | 9349 | explore-20261223-184854-f50495 |
| delay_restart_multiWAN | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 2.4 | 9278 | explore-20261223-184855-1ae8de |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

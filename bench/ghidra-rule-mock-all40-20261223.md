# Finding Accuracy Eval

- date: 2026-12-23 17:53:33
- label: `ghidra-rule-mock-all40-v3`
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
  "prompt_tokens_total": 465249,
  "completion_tokens_total": 10657,
  "total_tokens_total": 475906,
  "seconds_total_wall": 25.1,
  "tool_calls_total": 240
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 12176 | explore-20261223-175334-74de2b |
| form_fast_setting_wifi_set | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 14090 | explore-20261223-175334-3abbdd |
| formExpandDlnaFile | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 11579 | explore-20261223-175334-dbb611 |
| formQuickIndex | overflow | completed | insufficient_evidence | ✗ | - | 2/6 | 0.6 | 9950 | explore-20261223-175335-0a07df |
| formSetCfm | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 13199 | explore-20261223-175335-86ec61 |
| formSetClientState | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 13027 | explore-20261223-175335-a6c26b |
| formSetDeviceName | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 12385 | explore-20261223-175335-3b05b6 |
| formSetFirewallCfg | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 14768 | explore-20261223-175335-28318d |
| formSetIptv | cmdi | completed | supported | ✓ | - | 2/6 | 0.6 | 11932 | explore-20261223-175335-845c84 |
| formSetPPTPServer | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 11779 | explore-20261223-175336-ccc39e |
| formSetPPTPUserList | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 13512 | explore-20261223-175336-67d983 |
| formSetQosBand | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 12798 | explore-20261223-175336-139218 |
| formSetSafeWanWebMan | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 9929 | explore-20261223-175337-28ae6a |
| formSetSambaConf | cmdi | completed | supported | ✓ | - | 2/6 | 0.6 | 10324 | explore-20261223-175337-9ddec1 |
| formSetSpeedWan | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 10603 | explore-20261223-175337-86695c |
| formsetUsbUnload | cmdi | completed | supported | ✓ | - | 2/6 | 0.6 | 9329 | explore-20261223-175337-7494fd |
| formSetVirtualSer | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10363 | explore-20261223-175337-318b83 |
| formWifiBasicSet | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 16066 | explore-20261223-175337-605acc |
| formWifiWpsOOB | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 10682 | explore-20261223-175338-db6b13 |
| formWifiWpsStart | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 10207 | explore-20261223-175338-70abf9 |
| formWriteFacMac | cmdi | completed | supported | ✓ | - | 2/6 | 0.6 | 9274 | explore-20261223-175338-04b182 |
| fromAddressNat | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 10022 | explore-20261223-175338-92bfb5 |
| fromAdvSetLanip | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 16144 | explore-20261223-175338-f72d7f |
| fromDhcpListClient | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 10503 | explore-20261223-175338-f1b576 |
| fromNatStaticSetting | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 9623 | explore-20261223-175339-2a13f1 |
| fromSetIpMacBind | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 14011 | explore-20261223-175339-adf0b9 |
| fromSetRouteStatic | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 11767 | explore-20261223-175339-d4e4e0 |
| fromSetSysTime | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 11481 | explore-20261223-175340-a6f388 |
| fromSetWirelessRepeat | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 14634 | explore-20261223-175340-168466 |
| fromWizardHandle | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 16075 | explore-20261223-175340-807c61 |
| GetParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10354 | explore-20261223-175340-3099ec |
| R7WebsSecurityHandler | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 14154 | explore-20261223-175340-19166b |
| saveParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 14738 | explore-20261223-175340-37ba48 |
| setSchedWifi | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 12744 | explore-20261223-175341-13d0ed |
| setSmartPowerManagement | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 11994 | explore-20261223-175341-9a01fe |
| formMfgTest | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.6 | 9417 | explore-20261223-175341-5e6e44 |
| formGetWanParameter | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.7 | 12885 | explore-20261223-175342-a4e3a4 |
| formStartWifiWps | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.6 | 9119 | explore-20261223-175342-2e6207 |
| formSetUsbPrint | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.6 | 9177 | explore-20261223-175342-1cd39a |
| delay_restart_multiWAN | negative | completed | insufficient_evidence | - | ✗ | 2/6 | 0.8 | 9092 | explore-20261223-175342-dff28a |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

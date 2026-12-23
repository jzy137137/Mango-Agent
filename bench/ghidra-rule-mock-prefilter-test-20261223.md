# Finding Accuracy Eval

- date: 2026-12-23 19:35:52
- label: `ghidra-rule-mock-prefilter-test`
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
  "prompt_tokens_total": 411979,
  "completion_tokens_total": 9656,
  "total_tokens_total": 421635,
  "seconds_total_wall": 23.9,
  "tool_calls_total": 204
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 12285 | explore-20261223-193552-6cea2f |
| form_fast_setting_wifi_set | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 14212 | explore-20261223-193552-28d477 |
| formExpandDlnaFile | overflow | completed | supported | ✓ | - | 2/6 | 0.8 | 11687 | explore-20261223-193552-207c41 |
| formQuickIndex | overflow | prefiltered | insufficient_evidence | ✗ | - | 0/0 | 0 | 0 | - |
| formSetCfm | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 13303 | explore-20261223-193553-3091fb |
| formSetClientState | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 13138 | explore-20261223-193553-a0df70 |
| formSetDeviceName | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 12499 | explore-20261223-193553-3a8afb |
| formSetFirewallCfg | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 14883 | explore-20261223-193554-859dca |
| formSetIptv | cmdi | completed | supported | ✓ | - | 2/6 | 0.7 | 12039 | explore-20261223-193554-70a908 |
| formSetPPTPServer | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 11894 | explore-20261223-193554-b44e35 |
| formSetPPTPUserList | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 13633 | explore-20261223-193555-6b5e91 |
| formSetQosBand | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 12910 | explore-20261223-193555-a11c4b |
| formSetSafeWanWebMan | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10113 | explore-20261223-193555-a1d350 |
| formSetSambaConf | cmdi | completed | supported | ✓ | - | 2/6 | 0.7 | 10503 | explore-20261223-193555-d15fb8 |
| formSetSpeedWan | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10779 | explore-20261223-193555-3b9850 |
| formsetUsbUnload | cmdi | completed | supported | ✓ | - | 2/6 | 0.7 | 9508 | explore-20261223-193555-058ce1 |
| formSetVirtualSer | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10543 | explore-20261223-193556-f49444 |
| formWifiBasicSet | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 16244 | explore-20261223-193556-c0440a |
| formWifiWpsOOB | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10857 | explore-20261223-193556-6de85b |
| formWifiWpsStart | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10387 | explore-20261223-193557-08d995 |
| formWriteFacMac | cmdi | completed | supported | ✓ | - | 2/6 | 0.7 | 9453 | explore-20261223-193557-9ad36c |
| fromAddressNat | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10198 | explore-20261223-193557-555000 |
| fromAdvSetLanip | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 16321 | explore-20261223-193557-39e9ee |
| fromDhcpListClient | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10684 | explore-20261223-193557-9dce23 |
| fromNatStaticSetting | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 9805 | explore-20261223-193557-282da4 |
| fromSetIpMacBind | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 14188 | explore-20261223-193558-ceaa5d |
| fromSetRouteStatic | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 11946 | explore-20261223-193558-578c2b |
| fromSetSysTime | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 11653 | explore-20261223-193558-047246 |
| fromSetWirelessRepeat | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 14821 | explore-20261223-193559-6d4290 |
| fromWizardHandle | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 16252 | explore-20261223-193559-2838e2 |
| GetParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 10537 | explore-20261223-193559-13becd |
| R7WebsSecurityHandler | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 14338 | explore-20261223-193559-71ec18 |
| saveParentControlInfo | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 14924 | explore-20261223-193600-1768e1 |
| setSchedWifi | overflow | completed | supported | ✓ | - | 2/6 | 0.7 | 12917 | explore-20261223-193600-af4d7f |
| setSmartPowerManagement | overflow | completed | supported | ✓ | - | 2/6 | 0.6 | 12181 | explore-20261223-193600-ebde73 |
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

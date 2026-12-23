# Finding Accuracy Eval

- date: 2026-12-23 14:45:02
- label: `accuracy-r0-baseline`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `cloud-agent`; objective: `balanced`; escalate: False

## Summary

```json
{
  "truth_n": 35,
  "tp": 31,
  "fn": 4,
  "recall": 0.8857,
  "negatives_n": 5,
  "fp": 0,
  "tn": 5,
  "false_positive_rate": 0.0,
  "precision": 1.0,
  "f1": 0.9394,
  "supported_cases": 31,
  "evidence_verified_n": 31,
  "evidence_verified_rate": 1.0,
  "completed": 40,
  "errors": 0,
  "model_requests_total": 144,
  "prompt_tokens_total": 1381461,
  "completion_tokens_total": 57511,
  "total_tokens_total": 1438972,
  "seconds_total_wall": 1683.1,
  "tool_calls_total": 410
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | supported | ✓ | - | 2/7 | 31.6 | 16089 | explore-20261223-144502-198deb |
| form_fast_setting_wifi_set | overflow | completed | supported | ✓ | - | 2/6 | 34.6 | 18681 | explore-20261223-144502-d92863 |
| formExpandDlnaFile | overflow | completed | supported | ✓ | - | 4/14 | 55.4 | 44504 | explore-20261223-144502-bca9fb |
| formQuickIndex | overflow | completed | insufficient_evidence | ✗ | - | 4/10 | 46.5 | 30184 | explore-20261223-144534-bf7c37 |
| formSetCfm | overflow | completed | supported | ✓ | - | 2/7 | 29.9 | 19486 | explore-20261223-144537-b895d8 |
| formSetClientState | overflow | completed | supported | ✓ | - | 5/13 | 39.7 | 53258 | explore-20261223-144557-a63513 |
| formSetDeviceName | overflow | completed | supported | ✓ | - | 5/12 | 41.7 | 49594 | explore-20261223-144606-e734d3 |
| formSetFirewallCfg | overflow | completed | supported | ✓ | - | 5/14 | 41.5 | 63031 | explore-20261223-144620-022f04 |
| formSetIptv | cmdi | completed | supported | ✓ | - | 5/10 | 51.4 | 50123 | explore-20261223-144637-7ba550 |
| formSetPPTPServer | overflow | completed | supported | ✓ | - | 5/13 | 43.8 | 59203 | explore-20261223-144648-419a51 |
| formSetPPTPUserList | overflow | completed | supported | ✓ | - | 4/13 | 41.2 | 51093 | explore-20261223-144702-8a4099 |
| formSetQosBand | overflow | completed | supported | ✓ | - | 3/9 | 34.2 | 30654 | explore-20261223-144728-29b2f4 |
| formSetSafeWanWebMan | overflow | completed | insufficient_evidence | ✗ | - | 6/10 | 39.2 | 42562 | explore-20261223-144732-024b2c |
| formSetSambaConf | cmdi | completed | supported | ✓ | - | 2/7 | 29.5 | 14051 | explore-20261223-144743-638551 |
| formSetSpeedWan | overflow | completed | supported | ✓ | - | 2/7 | 31.3 | 13827 | explore-20261223-144803-70605f |
| formsetUsbUnload | cmdi | completed | supported | ✓ | - | 2/7 | 29.8 | 11786 | explore-20261223-144811-b214c9 |
| formSetVirtualSer | overflow | completed | supported | ✓ | - | 2/7 | 32.5 | 18153 | explore-20261223-144812-e18b4e |
| formWifiBasicSet | overflow | completed | supported | ✓ | - | 5/15 | 52.3 | 63924 | explore-20261223-144834-d9979a |
| formWifiWpsOOB | overflow | completed | supported | ✓ | - | 5/14 | 51.0 | 56860 | explore-20261223-144841-f3c88b |
| formWifiWpsStart | overflow | completed | supported | ✓ | - | 3/9 | 32.5 | 22124 | explore-20261223-144845-8d5902 |
| formWriteFacMac | cmdi | completed | supported | ✓ | - | 4/10 | 32.7 | 25711 | explore-20261223-144917-96b269 |
| fromAddressNat | overflow | completed | supported | ✓ | - | 4/14 | 42.4 | 33663 | explore-20261223-144926-587301 |
| fromAdvSetLanip | overflow | completed | insufficient_evidence | ✗ | - | 3/11 | 40.3 | 50673 | explore-20261223-144932-150355 |
| fromDhcpListClient | overflow | completed | supported | ✓ | - | 2/7 | 29.8 | 13595 | explore-20261223-144950-b30b8c |
| fromNatStaticSetting | overflow | completed | supported | ✓ | - | 3/10 | 34.0 | 22088 | explore-20261223-145009-f7cfcb |
| fromSetIpMacBind | overflow | completed | supported | ✓ | - | 2/7 | 28.5 | 19588 | explore-20261223-145012-7db9c1 |
| fromSetRouteStatic | overflow | completed | supported | ✓ | - | 3/7 | 45.2 | 30551 | explore-20261223-145020-c32c0c |
| fromSetSysTime | overflow | completed | supported | ✓ | - | 2/7 | 39.9 | 15996 | explore-20261223-145041-0de589 |
| fromSetWirelessRepeat | overflow | completed | supported | ✓ | - | 5/15 | 78.5 | 88748 | explore-20261223-145043-f7b193 |
| fromWizardHandle | overflow | completed | insufficient_evidence | ✗ | - | 3/9 | 54.4 | 36058 | explore-20261223-145105-4f9b51 |
| GetParentControlInfo | overflow | completed | supported | ✓ | - | 5/12 | 78.8 | 57158 | explore-20261223-145121-c1c401 |
| R7WebsSecurityHandler | overflow | completed | supported | ✓ | - | 5/15 | 54.0 | 64848 | explore-20261223-145200-bbd8ed |
| saveParentControlInfo | overflow | completed | supported | ✓ | - | 3/10 | 48.2 | 37210 | explore-20261223-145201-983b06 |
| setSchedWifi | overflow | completed | supported | ✓ | - | 4/11 | 48.9 | 61793 | explore-20261223-145240-bddb71 |
| setSmartPowerManagement | overflow | completed | supported | ✓ | - | 2/7 | 41.8 | 15917 | explore-20261223-145250-dbcd16 |
| formMfgTest | negative | completed | insufficient_evidence | - | ✗ | 2/7 | 36.5 | 11864 | explore-20261223-145254-4bdab2 |
| formGetWanParameter | negative | completed | insufficient_evidence | - | ✗ | 4/14 | 53.4 | 49424 | explore-20261223-145328-76856d |
| formStartWifiWps | negative | completed | contradicted | - | ✗ | 4/11 | 36.6 | 24808 | explore-20261223-145330-877839 |
| formSetUsbPrint | negative | completed | contradicted | - | ✗ | 5/12 | 39.8 | 32861 | explore-20261223-145331-0707f9 |
| delay_restart_multiWAN | negative | completed | insufficient_evidence | - | ✗ | 3/10 | 29.8 | 17231 | explore-20261223-150400-adc108 |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

# Finding Accuracy Eval

- date: 2026-12-23 15:15:50
- label: `accuracy-finding-r1-20261223`
- binary: `D:\chatgpt\cross-fw\tenda-ac18\httpd-rebuild.bin` (sha256 `addecb1e2d5e7bef...`)
- entry: `cloud-agent`; objective: `balanced`; escalate: False

## Summary

```json
{
  "truth_n": 35,
  "tp": 30,
  "fn": 5,
  "recall": 0.8571,
  "negatives_n": 5,
  "fp": 0,
  "tn": 5,
  "false_positive_rate": 0.0,
  "precision": 1.0,
  "f1": 0.9231,
  "supported_cases": 30,
  "evidence_verified_n": 30,
  "evidence_verified_rate": 1.0,
  "completed": 40,
  "errors": 0,
  "model_requests_total": 145,
  "prompt_tokens_total": 1442282,
  "completion_tokens_total": 56591,
  "total_tokens_total": 1498873,
  "seconds_total_wall": 1341.7,
  "tool_calls_total": 422
}
```

## Per case

| case | label | status | review | supported@truth | FP | rounds/tools | seconds | tokens | run_dir |
|---|---|---|---|---|---:|---|---:|---:|---|
| addWifiMacFilter | overflow | completed | insufficient_evidence | ✗ | - | 5/14 | 35.5 | 46061 | explore-20261223-151550-87dbe6 |
| form_fast_setting_wifi_set | overflow | completed | supported | ✓ | - | 2/7 | 30.3 | 29480 | explore-20261223-151550-065189 |
| formExpandDlnaFile | overflow | completed | supported | ✓ | - | 4/12 | 43.5 | 44447 | explore-20261223-151550-ba34f9 |
| formQuickIndex | overflow | completed | insufficient_evidence | ✗ | - | 5/13 | 47.8 | 40853 | explore-20261223-151620-544678 |
| formSetCfm | overflow | completed | supported | ✓ | - | 4/9 | 31.3 | 42745 | explore-20261223-151625-1c3c92 |
| formSetClientState | overflow | completed | supported | ✓ | - | 3/10 | 28.9 | 28284 | explore-20261223-151633-b4778b |
| formSetDeviceName | overflow | completed | supported | ✓ | - | 5/14 | 27.5 | 51672 | explore-20261223-151657-4c2d0d |
| formSetFirewallCfg | overflow | completed | supported | ✓ | - | 2/7 | 29.1 | 23012 | explore-20261223-151702-6d3126 |
| formSetIptv | cmdi | completed | supported | ✓ | - | 4/10 | 39.3 | 40299 | explore-20261223-151708-860c77 |
| formSetPPTPServer | overflow | completed | supported | ✓ | - | 4/11 | 32.4 | 47620 | explore-20261223-151724-49a1d6 |
| formSetPPTPUserList | overflow | completed | supported | ✓ | - | 5/12 | 42.4 | 75954 | explore-20261223-151731-24be32 |
| formSetQosBand | overflow | completed | supported | ✓ | - | 4/14 | 30.1 | 45220 | explore-20261223-151747-bb59fb |
| formSetSafeWanWebMan | overflow | completed | insufficient_evidence | ✗ | - | 6/16 | 37.1 | 50503 | explore-20261223-151757-ac6be8 |
| formSetSambaConf | cmdi | completed | supported | ✓ | - | 2/7 | 24.6 | 14486 | explore-20261223-151814-2d04fb |
| formSetSpeedWan | overflow | completed | supported | ✓ | - | 2/7 | 21.3 | 13510 | explore-20261223-151817-2a83f7 |
| formsetUsbUnload | cmdi | completed | supported | ✓ | - | 2/7 | 23.5 | 11826 | explore-20261223-151834-b9f739 |
| formSetVirtualSer | overflow | completed | supported | ✓ | - | 2/7 | 25.1 | 18136 | explore-20261223-151838-7d9057 |
| formWifiBasicSet | overflow | completed | supported | ✓ | - | 4/11 | 29.7 | 51704 | explore-20261223-151839-dd634d |
| formWifiWpsOOB | overflow | completed | supported | ✓ | - | 4/14 | 31.1 | 42662 | explore-20261223-151857-5eeaf4 |
| formWifiWpsStart | overflow | completed | supported | ✓ | - | 3/11 | 34.1 | 24051 | explore-20261223-151904-6253cb |
| formWriteFacMac | cmdi | completed | supported | ✓ | - | 3/10 | 34.0 | 19852 | explore-20261223-151909-7bf67e |
| fromAddressNat | overflow | completed | supported | ✓ | - | 5/14 | 36.0 | 42259 | explore-20261223-151928-38ebf1 |
| fromAdvSetLanip | overflow | completed | insufficient_evidence | ✗ | - | 6/16 | 45.5 | 107261 | explore-20261223-151938-ad55fa |
| fromDhcpListClient | overflow | completed | supported | ✓ | - | 2/7 | 26.9 | 13332 | explore-20261223-151942-ee91d8 |
| fromNatStaticSetting | overflow | completed | supported | ✓ | - | 6/13 | 37.2 | 47999 | explore-20261223-152004-de512d |
| fromSetIpMacBind | overflow | completed | supported | ✓ | - | 2/7 | 27.9 | 19623 | explore-20261223-152009-1e729f |
| fromSetRouteStatic | overflow | completed | supported | ✓ | - | 3/9 | 32.9 | 29086 | explore-20261223-152023-c92189 |
| fromSetSysTime | overflow | completed | supported | ✓ | - | 2/7 | 27.8 | 16436 | explore-20261223-152037-0fa041 |
| fromSetWirelessRepeat | overflow | completed | insufficient_evidence | ✗ | - | 5/12 | 46.9 | 62390 | explore-20261223-152042-5d2fea |
| fromWizardHandle | overflow | completed | supported | ✓ | - | 3/9 | 32.7 | 35808 | explore-20261223-152056-1e3b89 |
| GetParentControlInfo | overflow | completed | supported | ✓ | - | 4/15 | 42.3 | 42499 | explore-20261223-152105-c79905 |
| R7WebsSecurityHandler | overflow | completed | supported | ✓ | - | 5/11 | 48.0 | 79833 | explore-20261223-152128-5b802e |
| saveParentControlInfo | overflow | completed | supported | ✓ | - | 5/15 | 39.3 | 64868 | explore-20261223-152129-9a1128 |
| setSchedWifi | overflow | completed | supported | ✓ | - | 4/12 | 36.2 | 48542 | explore-20261223-152147-b0b115 |
| setSmartPowerManagement | overflow | completed | supported | ✓ | - | 2/7 | 26.6 | 15526 | explore-20261223-152208-13fd91 |
| formMfgTest | negative | completed | insufficient_evidence | - | ✗ | 2/7 | 24.1 | 11794 | explore-20261223-152216-b2b80d |
| formGetWanParameter | negative | completed | insufficient_evidence | - | ✗ | 3/11 | 40.7 | 36371 | explore-20261223-152224-790cab |
| formStartWifiWps | negative | completed | contradicted | - | ✗ | 3/9 | 28.4 | 17642 | explore-20261223-152235-a6dd55 |
| formSetUsbPrint | negative | completed | insufficient_evidence | - | ✗ | 4/11 | 38.3 | 33960 | explore-20261223-152241-84923b |
| delay_restart_multiWAN | negative | completed | insufficient_evidence | - | ✗ | 2/7 | 25.4 | 11267 | explore-20261223-152303-2895c6 |

## Caveats

- truth = AC15 NVD function truth mapped by function name to the current rebuild binary;
  negatives = 4 mapped known non-truth functions (one of 5 original negatives could not be mapped).
- precision/F1 combine truth35 and negatives; negatives are a small non-exhaustive sample,
  so precision is indicative, not a full-binary false-positive rate.
- supported_at_truth requires a supported finding whose address equals the truth case address;
  a supported finding at another address is visible via `supported_n` and finding_addresses.

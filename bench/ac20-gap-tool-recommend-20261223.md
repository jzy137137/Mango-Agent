# Post-firmware gap report

- record: `accuracy-blind-ranked-ac20-ghidra-20261223.json`
- online: False

## Summary

```json
{
  "runs": 69,
  "prefiltered": 51,
  "api": 18,
  "completed": 15,
  "budget_exhausted": 3,
  "model_error": 0,
  "truth_supported": 7,
  "non_truth_supported": 3,
  "prefilter_reasons": {
    "no_chain": 51
  },
  "truth_total": 19
}
```

## Gaps

- **no_chain** (51): prefilter no_chain（链/数据流缺口）；examples: formSetPPTPServer, form_fast_setting_wifi_set, formSetPPTPUserList, TendaTelnet
- **candidate_coverage** (6): truth 不在 handler 候选集（候选覆盖缺口）；examples: formSetRebootTimer, fromSetSysTime, sub_46A2AC, set_qosMib_list
- **budget_exhausted** (3): 预算用尽（候选优先级/预算缺口）；examples: formAddMacfilterRule, formDelMacfilterRule, fromAdvSetLanip
- **insufficient_evidence** (1): 模型判 insufficient（证据不足）；examples: fromSetWirelessRepeat

## Recommendations

### no_chain — query: `Ghidra p-code taint analysis script`

summary: curated_index candidates=5

- [offline] Ghidra — https://github.com/NationalSecurityAgency/ghidra
- [offline] Semgrep — https://github.com/semgrep/semgrep
- [offline] radare2 — https://github.com/radareorg/radare2
- [offline] CodeQL — https://github.com/github/codeql
- [offline] Rizin — https://github.com/rizinorg/rizin

### candidate_coverage — query: `firmware HTTP handler discovery Ghidra script`

summary: curated_index candidates=5

- [offline] fwmap — https://github.com/hhd-yry/fwmap
- [offline] Ghidra — https://github.com/NationalSecurityAgency/ghidra
- [offline] firmware-auditor — https://github.com/RichJJ98/firmware-auditor
- [offline] Binwalk — https://github.com/ReFirmLabs/binwalk
- [offline] EMBA — https://github.com/e-m-b-a/emba

### budget_exhausted — query: `binary static analysis candidate prioritization tool`

summary: curated_index candidates=5

- [offline] Ghidra — https://github.com/NationalSecurityAgency/ghidra
- [offline] firmware-auditor — https://github.com/RichJJ98/firmware-auditor
- [offline] Rizin — https://github.com/rizinorg/rizin
- [offline] Joern — https://github.com/joernio/joern
- [offline] angr — https://github.com/angr/angr

### insufficient_evidence — query: `Ghidra decompiler dataflow vulnerability analysis script`

summary: curated_index candidates=5

- [offline] Ghidra — https://github.com/NationalSecurityAgency/ghidra
- [offline] radare2 — https://github.com/radareorg/radare2
- [offline] Rizin — https://github.com/rizinorg/rizin
- [offline] EMBA — https://github.com/e-m-b-a/emba
- [offline] angr — https://github.com/angr/angr


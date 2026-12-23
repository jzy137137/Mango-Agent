# Post-firmware gap report

- record: `accuracy-blind-ranked-ac20-ghidra-20261223.json`
- online: True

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

summary: curated_index candidates=4 github=0 web=4

- [offline] Ghidra — https://github.com/NationalSecurityAgency/ghidra
- [offline] Semgrep — https://github.com/semgrep/semgrep
- [offline] radare2 — https://github.com/radareorg/radare2
- [offline] CodeQL — https://github.com/github/codeql
- [online:web_search] GitHub - overkazaf/VulnHunter4Ghidra: Hybrid High P-Code SSA & angr VEX/Z3 binary taint analysis & CWE vulnerability scanner for Ghidra and SARIF CI/CD (ELF, PE, Mach-O, JNI .so, firmware) — https://o — https://github.com/overkazaf/VulnHunter4Ghidra#1
- [online:web_search] microtaint — https://pypi.org/project/microtaint/0.2.0/#1
- [online:web_search] ctadl — https://pypi.org/project/ctadl/0.11.1/#1

### candidate_coverage — query: `firmware HTTP handler discovery Ghidra script`

summary: curated_index candidates=4 github=0 web=4

- [offline] fwmap — https://github.com/hhd-yry/fwmap
- [offline] Ghidra — https://github.com/NationalSecurityAgency/ghidra
- [offline] firmware-auditor — https://github.com/RichJJ98/firmware-auditor
- [offline] Binwalk — https://github.com/ReFirmLabs/binwalk
- [online:web_search] command-inj... | tangjunyi23/IOTAgent Agent Skill | SkillsMP — https://skillsmp.com/de/creators/tangjunyi23/iotagent/skills-command-injection#1
- [online:web_search] reverser-firmware Agent Skill | Bit…ty/Decepticon | SkillsMP — https://skillsmp.com/ko/creators/bittersecurity/decepticon/packages-decepticon-decepticon-skills-standard-reverser-firmware#1


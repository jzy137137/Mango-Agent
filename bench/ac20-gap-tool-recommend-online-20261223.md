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


## 没有现成工具时的建议 / 待确认问题

### no_chain — online_candidates_found_need_human_review

建议: 现有链引擎没有覆盖该路径：可尝试自研/改造 Ghidra p-code、函数指针解析或符号执行脚本；也可先人工复核关键 helper。

下一步: review_then_tool_pipeline

- [ ] no_chain 里是否优先处理 PTR_LAB 间接调用、helper 内复制循环等特定模式？
- [ ] 是否允许引入或自研需要本地编译/运行的 Ghidra/符号执行脚本？
- [ ] 该固件是否允许 QEMU/FirmAE 等动态或仿真验证，还是只做纯静态？

### candidate_coverage — online_candidates_found_need_human_review

建议: truth/重点函数不在 handler 候选集：可把 handler-map 全量纳入候选，或增加 handler_callee 的归因/入口规则；需要先确认 truth 口径。

下一步: review_then_tool_pipeline

- [ ] handler_callee 的函数（如 helper）是否也应作为 truth？如果是，按函数地址还是按所属 handler 记？
- [ ] 是否允许把 handler-map 的 197 个 handler 全量作为候选（会增加 API 成本）？
- [ ] candidate_coverage 的漏候选是候选队列问题，还是 NVD 函数名/地址映射问题？


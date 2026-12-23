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


## 没有现成工具时的建议 / 待确认问题

### no_chain — offline_only_need_online_check_or_suggestion

建议: 现有链引擎没有覆盖该路径：可尝试自研/改造 Ghidra p-code、函数指针解析或符号执行脚本；也可先人工复核关键 helper。

下一步: online_check_or_send_suggestion_or_question

- [ ] no_chain 里是否优先处理 PTR_LAB 间接调用、helper 内复制循环等特定模式？
- [ ] 是否允许引入或自研需要本地编译/运行的 Ghidra/符号执行脚本？
- [ ] 该固件是否允许 QEMU/FirmAE 等动态或仿真验证，还是只做纯静态？

### candidate_coverage — offline_only_need_online_check_or_suggestion

建议: truth/重点函数不在 handler 候选集：可把 handler-map 全量纳入候选，或增加 handler_callee 的归因/入口规则；需要先确认 truth 口径。

下一步: online_check_or_send_suggestion_or_question

- [ ] handler_callee 的函数（如 helper）是否也应作为 truth？如果是，按函数地址还是按所属 handler 记？
- [ ] 是否允许把 handler-map 的 197 个 handler 全量作为候选（会增加 API 成本）？
- [ ] candidate_coverage 的漏候选是候选队列问题，还是 NVD 函数名/地址映射问题？

### budget_exhausted — offline_only_need_online_check_or_suggestion

建议: fast 预算用尽：可提高该 case 的预算（accurate/maximum），或增加候选优先级让高价值 case 先跑；不要无差别加预算。

下一步: online_check_or_send_suggestion_or_question

- [ ] budget_exhausted 的 case 是否都是高价值候选？是否允许对少数 case 用 accurate retry？
- [ ] 成本上限和召回率优先哪个？单固件可接受的 API 预算是多少？

### insufficient_evidence — offline_only_need_online_check_or_suggestion

建议: 模型判证据不足：可补充 helper 证据/调用链，或人工复核该函数的鉴权、长度上限与运行时可达性；不要把 runtime 未知直接当反证。

下一步: online_check_or_send_suggestion_or_question

- [ ] 该函数是否可由未认证请求到达（鉴权状态）？
- [ ] 输入长度是否在 HTTP 层或入口有上限？能否提供运行时/配置证据？
- [ ] insufficient 的 case 是否希望进入人工复核队列，还是继续让模型换预算重试？


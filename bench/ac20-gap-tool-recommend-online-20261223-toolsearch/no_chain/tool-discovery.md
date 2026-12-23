# 外部工具检索报告

- 查询：`Ghidra p-code taint analysis script`
- 离线索引：17 个工具

> 仅作工具发现线索：`recommendation_only=true`、`install_allowed=false`、外部内容不可信；不下载、不安装、不执行，也不作为漏洞证据。

## 一、离线索引命中

| 工具 | 能力 | 为什么推荐 |
|---|---|---|
| Ghidra | decompile, disassemble, static_analysis, headless, xrefs, call_graph, scripting | matched query/capability terms: ghidra, analysis, script, p-code |
| Semgrep | source_static_analysis, pattern_matching, taint_analysis, rule_scan | matched query/capability terms: taint, analysis |
| radare2 | disassemble, static_analysis, xrefs, call_graph, scripting, json_output | matched query/capability terms: analysis, script |
| CodeQL | source_static_analysis, data_flow, taint_analysis, queries | matched query/capability terms: taint, analysis |

## 二、联网检索统计

- 来源：github, web
- 每个来源的最多查询数：1
- 短查询：`{"github": ["Ghidra p-code taint analysis script"], "web": ["Ghidra p-code taint analysis script tool github"]}`
- 请求：web=1 次（计费 1 次），github=1 次；缓存命中 web=0、github=0
- 预估费用：约 ¥0.005
- 过滤：1 条（github_non_tool_page=1）

## 三、新候选（索引外，3 个）

| 名称 | 来源 | 链接 | 证据 | 说明 |
|---|---|---|---|---|
| GitHub - overkazaf/VulnHunter4Ghidra: Hybrid High P-Code SSA & angr VEX/Z3 binary taint analysis & CWE vulnerability scanner for Ghidra and SARIF CI/CD (ELF, PE, Mach-O, JNI .so, firmware) — https://o | web_search | https://github.com/overkazaf/VulnHunter4Ghidra#1 | authority=3 · rerank=2.2201322615146637 | # GitHub - overkazaf/VulnHunter4Ghidra: Hybrid High P-Code SSA & angr VEX/Z3 binary taint analysis & CWE vulnerability s |
| microtaint | web_search | https://pypi.org/project/microtaint/0.2.0/#1 | authority=4 · rerank=1.567737102508545 | # Microtaint Microtaint is a lightweight, strictly typed Python library for generating bit-precise taint dataflow rules  |
| ctadl | web_search | https://pypi.org/project/ctadl/0.11.1/#1 | authority=4 · rerank=1.5443928241729736 | # CTADL CTADL (pronounced "citadel" or mispronounced "see-taddle") is a static program slicer and taint analyzer. It tak |

## 四、联网命中的已收录工具（0 个）

（无）

---
详细结构化结果见同目录 `tool-discovery.json`；联网结果仅作线索，接入前需要人工确认、沙箱验证。

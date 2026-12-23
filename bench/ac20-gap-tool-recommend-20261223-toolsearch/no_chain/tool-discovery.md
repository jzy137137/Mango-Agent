# 外部工具检索报告

- 查询：`Ghidra p-code taint analysis script`
- 离线索引：17 个工具
- 模式：offline（禁止联网；模型/检索/抓取仅允许本机）

> 仅作工具发现线索：`recommendation_only=true`、`install_allowed=false`、外部内容不可信；不下载、不安装、不执行，也不作为漏洞证据。

## 一、离线索引命中

| 工具 | 能力 | 为什么推荐 |
|---|---|---|
| Ghidra | decompile, disassemble, static_analysis, headless, xrefs, call_graph, scripting | matched query/capability terms: ghidra, analysis, script, p-code |
| Semgrep | source_static_analysis, pattern_matching, taint_analysis, rule_scan | matched query/capability terms: taint, analysis |
| radare2 | disassemble, static_analysis, xrefs, call_graph, scripting, json_output | matched query/capability terms: analysis, script |
| CodeQL | source_static_analysis, data_flow, taint_analysis, queries | matched query/capability terms: taint, analysis |
| Rizin | disassemble, static_analysis, xrefs, scripting, json_output | matched query/capability terms: analysis, script |

---
详细结构化结果见同目录 `tool-discovery.json`；联网结果仅作线索，接入前需要人工确认、沙箱验证。

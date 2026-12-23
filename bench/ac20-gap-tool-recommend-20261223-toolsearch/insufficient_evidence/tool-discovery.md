# 外部工具检索报告

- 查询：`Ghidra decompiler dataflow vulnerability analysis script`
- 离线索引：17 个工具
- 模式：offline（禁止联网；模型/检索/抓取仅允许本机）

> 仅作工具发现线索：`recommendation_only=true`、`install_allowed=false`、外部内容不可信；不下载、不安装、不执行，也不作为漏洞证据。

## 一、离线索引命中

| 工具 | 能力 | 为什么推荐 |
|---|---|---|
| Ghidra | decompile, disassemble, static_analysis, headless, xrefs, call_graph, scripting | matched query/capability terms: ghidra, analysis, script, decompiler |
| radare2 | disassemble, static_analysis, xrefs, call_graph, scripting, json_output | matched query/capability terms: analysis, script, decompiler |
| Rizin | disassemble, static_analysis, xrefs, scripting, json_output | matched query/capability terms: analysis, script, decompiler |
| EMBA | firmware_analysis, static_analysis, vulnerability_scan, reporting, firmware_unpack | matched query/capability terms: vulnerability, analysis |
| angr | symbolic_execution, binary_analysis, cfg, data_flow, vulnerability_search | matched query/capability terms: vulnerability, analysis |

---
详细结构化结果见同目录 `tool-discovery.json`；联网结果仅作线索，接入前需要人工确认、沙箱验证。

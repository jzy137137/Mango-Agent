# 外部工具检索报告

- 查询：`firmware HTTP handler discovery Ghidra script`
- 离线索引：17 个工具
- 模式：offline（禁止联网；模型/检索/抓取仅允许本机）

> 仅作工具发现线索：`recommendation_only=true`、`install_allowed=false`、外部内容不可信；不下载、不安装、不执行，也不作为漏洞证据。

## 一、离线索引命中

| 工具 | 能力 | 为什么推荐 |
|---|---|---|
| fwmap | firmware_scan, route_discovery, endpoint_mapping, source_sink, auth, chain_analysis, firmware_profile | matched query/capability terms: firmware, discovery, handler, ghidra |
| Ghidra | decompile, disassemble, static_analysis, headless, xrefs, call_graph, scripting | matched query/capability terms: ghidra, script |
| firmware-auditor | static_analysis, binary_hardening, filesystem_hygiene, rootfs_audit, sbom | matched query/capability terms: firmware |
| Binwalk | firmware_unpack, signature_scan, filesystem_extraction | matched query/capability terms: firmware |
| EMBA | firmware_analysis, static_analysis, vulnerability_scan, reporting, firmware_unpack | matched query/capability terms: firmware |

---
详细结构化结果见同目录 `tool-discovery.json`；联网结果仅作线索，接入前需要人工确认、沙箱验证。

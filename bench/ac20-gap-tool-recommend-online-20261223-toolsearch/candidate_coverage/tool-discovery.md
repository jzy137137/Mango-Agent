# 外部工具检索报告

- 查询：`firmware HTTP handler discovery Ghidra script`
- 离线索引：17 个工具

> 仅作工具发现线索：`recommendation_only=true`、`install_allowed=false`、外部内容不可信；不下载、不安装、不执行，也不作为漏洞证据。

## 一、离线索引命中

| 工具 | 能力 | 为什么推荐 |
|---|---|---|
| fwmap | firmware_scan, route_discovery, endpoint_mapping, source_sink, auth, chain_analysis, firmware_profile | matched query/capability terms: firmware, discovery, handler, ghidra |
| Ghidra | decompile, disassemble, static_analysis, headless, xrefs, call_graph, scripting | matched query/capability terms: ghidra, script |
| firmware-auditor | static_analysis, binary_hardening, filesystem_hygiene, rootfs_audit, sbom | matched query/capability terms: firmware |
| Binwalk | firmware_unpack, signature_scan, filesystem_extraction | matched query/capability terms: firmware |

## 二、联网检索统计

- 来源：github, web
- 每个来源的最多查询数：1
- 短查询：`{"github": ["firmware HTTP handler discovery Ghidra script"], "web": ["firmware HTTP handler discovery Ghidra script tool github"]}`
- 请求：web=1 次（计费 1 次），github=1 次；缓存命中 web=0、github=0
- 预估费用：约 ¥0.005
- 过滤：2 条（github_non_tool_page=2）

## 三、新候选（索引外，2 个）

| 名称 | 来源 | 链接 | 证据 | 说明 |
|---|---|---|---|---|
| command-inj... / tangjunyi23/IOTAgent Agent Skill / SkillsMP | web_search | https://skillsmp.com/de/creators/tangjunyi23/iotagent/skills-command-injection#1 | authority=2 · rerank=1.1965386867523193 | # command-injection Command injection vulnerability hunting in IoT firmware. Use when analyzing CGI binaries, web server |
| reverser-firmware Agent Skill / Bit…ty/Decepticon / SkillsMP | web_search | https://skillsmp.com/ko/creators/bittersecurity/decepticon/packages-decepticon-decepticon-skills-standard-reverser-firmware#1 | authority=2 · rerank=1.1355708837509155 | # reverser-firmware Router / IoT firmware extraction pipeline — unpack nested filesystems, locate web server, identify b |

## 四、联网命中的已收录工具（0 个）

（无）

---
详细结构化结果见同目录 `tool-discovery.json`；联网结果仅作线索，接入前需要人工确认、沙箱验证。
